use std::time::Duration;

use anyhow::{Result, anyhow};
use russh::{Channel, ChannelMsg, client};
use tokio::time::timeout;
use uuid::Uuid;

/// SFTP 单包读写块大小（32 KiB，兼容 OpenSSH / Dropbear / RouterOS 等全部实现）
pub const SFTP_CHUNK_SIZE: usize = 32 * 1024;
/// MCP 单次 SFTP 文件传输上限（32 MiB，防内存无界增长）
pub const MAX_SFTP_TRANSFER_BYTES: usize = 32 * 1024 * 1024;
/// 单个 SFTP 数据包最大长度（4 MiB）
const MAX_SFTP_PACKET_LEN: usize = 4 * 1024 * 1024;

const SFTP_PROTOCOL_VERSION: u32 = 3;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_ATTRS: u8 = 105;
const SSH_FXP_EXTENDED: u8 = 200;

const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;
const SSH_FXF_EXCL: u32 = 0x0000_0020;

const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_OP_UNSUPPORTED: u32 = 8;

const POSIX_RENAME_EXT: &str = "posix-rename@openssh.com";
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
/// 合法 POSIX 文件权限位上限（`0o7777`）
pub const MAX_POSIX_MODE: u32 = 0o7777;
/// SFTP 子系统 `ChannelMsg::Success` 之前的预读缓冲上限（256 KiB；正常服务端在收到 SSH_FXP_INIT 前不会发送大块数据）
const MAX_SFTP_PRE_SUCCESS_BUF_LEN: usize = 256 * 1024;
/// SFTP 协议交互期接收缓冲区上限（单包上限 4 MiB + 64 KiB 帧尾余量）
const MAX_SFTP_READ_BUF_LEN: usize = MAX_SFTP_PACKET_LEN + 64 * 1024;

struct SftpSession {
    channel: Channel<client::Msg>,
    read_buf: Vec<u8>,
    next_req_id: u32,
    has_posix_rename: bool,
}

impl Drop for SftpSession {
    fn drop(&mut self) {
        crate::storage::zeroize_slice(&mut self.read_buf);
    }
}

struct ZeroizingByteBuf(Vec<u8>);

impl Drop for ZeroizingByteBuf {
    fn drop(&mut self) {
        crate::storage::zeroize_slice(&mut self.0);
    }
}

/// 消费 `buf[..prefix_len]` 并在缩减 `len` 前将已消费/平移后的残留尾部区间完整覆写清零，
/// 彻底消除 `Vec::drain` 在 `[len..capacity]` 残留远端敏感文件明文的问题（修复 [MED-03]）。
fn consume_and_zeroize_prefix(buf: &mut Vec<u8>, prefix_len: usize) {
    let old_len = buf.len();
    let drain_len = prefix_len.min(old_len);
    let new_len = old_len - drain_len;
    if new_len > 0 && drain_len > 0 {
        buf.copy_within(drain_len..old_len, 0);
    }
    crate::storage::zeroize_slice(&mut buf[new_len..old_len]);
    buf.truncate(new_len);
}

const SFTP_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

impl SftpSession {
    async fn close_raw_channel(channel: &Channel<client::Msg>) -> bool {
        let _ = timeout(SFTP_CLOSE_TIMEOUT, channel.eof()).await;
        matches!(timeout(SFTP_CLOSE_TIMEOUT, channel.close()).await, Ok(Ok(())))
    }

    async fn init(mut channel: Channel<client::Msg>) -> Result<Self> {
        if let Err(e) = channel.request_subsystem(true, "sftp").await {
            let _ = Self::close_raw_channel(&channel).await;
            return Err(anyhow!("请求远端 SFTP 子系统失败: {}", e));
        }

        let mut read_buf = Vec::new();
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) => {
                    crate::storage::zeroize_slice(&mut read_buf);
                    let _ = Self::close_raw_channel(&channel).await;
                    return Err(anyhow!("远端服务器未启用或拒绝 SFTP 子系统"));
                }
                Some(ChannelMsg::Data { data }) => {
                    if read_buf.len().saturating_add(data.len()) > MAX_SFTP_PRE_SUCCESS_BUF_LEN {
                        crate::storage::zeroize_slice(&mut read_buf);
                        let _ = Self::close_raw_channel(&channel).await;
                        return Err(anyhow!("SFTP 子系统握手接收缓冲区超出安全上限"));
                    }
                    read_buf.extend_from_slice(&data);
                }
                Some(ChannelMsg::ExtendedData { .. })
                | Some(ChannelMsg::WindowAdjusted { .. }) => {}
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    crate::storage::zeroize_slice(&mut read_buf);
                    let _ = Self::close_raw_channel(&channel).await;
                    return Err(anyhow!("远端在 SFTP 子系统协商前关闭了通道"));
                }
                _ => {}
            }
        }

        let mut session = Self {
            channel,
            read_buf,
            next_req_id: 1,
            has_posix_rename: false,
        };

        let mut init_payload = Vec::with_capacity(5);
        init_payload.push(SSH_FXP_INIT);
        init_payload.extend_from_slice(&SFTP_PROTOCOL_VERSION.to_be_bytes());
        if let Err(e) = session.send_packet(&init_payload).await {
            let _ = session.finish().await;
            return Err(e);
        }

        let version_pkt = match session.read_packet().await {
            Ok(pkt) => pkt,
            Err(e) => {
                let _ = session.finish().await;
                return Err(e);
            }
        };
        if version_pkt.first().copied() != Some(SSH_FXP_VERSION) || version_pkt.len() < 5 {
            let _ = session.finish().await;
            return Err(anyhow!("SFTP 协议握手失败：远端未返回有效的 SSH_FXP_VERSION"));
        }

        // 解析 SSH_FXP_VERSION 附带的扩展能力列表（如 OpenSSH `posix-rename@openssh.com`）
        let mut ext_cur = PacketCursor::new(&version_pkt[5..]);
        while ext_cur.remaining() >= 4 {
            let Ok(ext_name) = ext_cur.read_bytes() else {
                break;
            };
            let Ok(_ext_data) = ext_cur.read_bytes() else {
                break;
            };
            if ext_name == POSIX_RENAME_EXT.as_bytes() {
                session.has_posix_rename = true;
            }
        }

        Ok(session)
    }

    fn alloc_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        id
    }

    async fn send_packet(&self, body: &[u8]) -> Result<()> {
        let len: u32 = body
            .len()
            .try_into()
            .map_err(|_| anyhow!("SFTP 数据包长度溢出"))?;
        let mut frame = ZeroizingByteBuf(Vec::with_capacity(4 + body.len()));
        frame.0.extend_from_slice(&len.to_be_bytes());
        frame.0.extend_from_slice(body);
        self.channel
            .data(&frame.0[..])
            .await
            .map_err(|e| anyhow!("发送 SFTP 数据包失败: {}", e))
    }

    async fn read_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.read_buf.len() >= 4 {
                let pkt_len = u32::from_be_bytes([
                    self.read_buf[0],
                    self.read_buf[1],
                    self.read_buf[2],
                    self.read_buf[3],
                ]) as usize;
                if pkt_len == 0 || pkt_len > MAX_SFTP_PACKET_LEN {
                    return Err(anyhow!("SFTP 响应数据包长度异常 ({} bytes)", pkt_len));
                }
                let total = 4 + pkt_len;
                if self.read_buf.len() >= total {
                    let body = self.read_buf[4..total].to_vec();
                    consume_and_zeroize_prefix(&mut self.read_buf, total);
                    return Ok(body);
                }
            }

            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    if self.read_buf.len().saturating_add(data.len()) > MAX_SFTP_READ_BUF_LEN {
                        return Err(anyhow!("SFTP 接收缓冲区超出安全上限"));
                    }
                    self.read_buf.extend_from_slice(&data);
                }
                Some(ChannelMsg::ExtendedData { .. })
                | Some(ChannelMsg::WindowAdjusted { .. })
                | Some(ChannelMsg::Success) => {}
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(anyhow!("SFTP 通道在读取完整响应前已关闭"));
                }
                _ => {}
            }
        }
    }

    async fn open_file(
        &mut self,
        remote_path: &str,
        pflags: u32,
        permissions: Option<u32>,
    ) -> Result<Vec<u8>> {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(32 + remote_path.len());
        body.push(SSH_FXP_OPEN);
        body.extend_from_slice(&req_id.to_be_bytes());
        write_sftp_bytes(&mut body, remote_path.as_bytes())?;
        body.extend_from_slice(&pflags.to_be_bytes());
        if let Some(mode) = permissions {
            body.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
            body.extend_from_slice(&mode.to_be_bytes());
        } else {
            body.extend_from_slice(&0u32.to_be_bytes());
        }
        self.send_packet(&body).await?;

        let resp = self.read_packet().await?;
        let mut cur = PacketCursor::new(&resp);
        let pkt_type = cur.read_u8()?;
        let resp_id = cur.read_u32()?;
        if resp_id != req_id {
            return Err(anyhow!("SFTP OPEN 响应序号不匹配"));
        }
        match pkt_type {
            SSH_FXP_HANDLE => cur.read_bytes(),
            SSH_FXP_STATUS => {
                let (code, msg) = cur.read_status_tail()?;
                Err(anyhow!(
                    "SFTP 打开远端文件失败 ({}): {}",
                    sftp_status_label(code),
                    msg
                ))
            }
            other => Err(anyhow!("SFTP OPEN 返回未预期包类型: {}", other)),
        }
    }

    async fn close_handle(&mut self, handle: &[u8]) {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(16 + handle.len());
        body.push(SSH_FXP_CLOSE);
        body.extend_from_slice(&req_id.to_be_bytes());
        if write_sftp_bytes(&mut body, handle).is_ok()
            && matches!(
                timeout(SFTP_CLOSE_TIMEOUT, self.send_packet(&body)).await,
                Ok(Ok(()))
            )
        {
            let _ = timeout(SFTP_CLOSE_TIMEOUT, self.read_packet()).await;
        }
    }

    async fn write_all_chunks(&mut self, handle: &[u8], data: &[u8]) -> Result<()> {
        let mut offset = 0u64;
        for chunk in data.chunks(SFTP_CHUNK_SIZE) {
            let req_id = self.alloc_req_id();
            let mut body = ZeroizingByteBuf(Vec::with_capacity(24 + handle.len() + chunk.len()));
            body.0.push(SSH_FXP_WRITE);
            body.0.extend_from_slice(&req_id.to_be_bytes());
            write_sftp_bytes(&mut body.0, handle)?;
            body.0.extend_from_slice(&offset.to_be_bytes());
            write_sftp_bytes(&mut body.0, chunk)?;
            self.send_packet(&body.0).await?;
            drop(body);

            let resp = self.read_packet().await?;
            let mut cur = PacketCursor::new(&resp);
            let pkt_type = cur.read_u8()?;
            let resp_id = cur.read_u32()?;
            if resp_id != req_id || pkt_type != SSH_FXP_STATUS {
                return Err(anyhow!("SFTP WRITE 响应格式异常"));
            }
            let (code, msg) = cur.read_status_tail()?;
            if code != SSH_FX_OK {
                return Err(anyhow!(
                    "SFTP 写入远端文件失败 ({}): {}",
                    sftp_status_label(code),
                    msg
                ));
            }
            offset = offset.saturating_add(chunk.len() as u64);
        }
        Ok(())
    }

    async fn read_all_chunks(&mut self, handle: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
        let mut out = ZeroizingByteBuf(Vec::new());
        let mut offset = 0u64;
        loop {
            let req_id = self.alloc_req_id();
            let mut body = Vec::with_capacity(24 + handle.len());
            body.push(SSH_FXP_READ);
            body.extend_from_slice(&req_id.to_be_bytes());
            write_sftp_bytes(&mut body, handle)?;
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&(SFTP_CHUNK_SIZE as u32).to_be_bytes());
            self.send_packet(&body).await?;

            let mut resp = ZeroizingByteBuf(self.read_packet().await?);
            let mut cur = PacketCursor::new(&resp.0);
            let pkt_type = cur.read_u8()?;
            let resp_id = cur.read_u32()?;
            if resp_id != req_id {
                return Err(anyhow!("SFTP READ 响应序号不匹配"));
            }
            match pkt_type {
                SSH_FXP_DATA => {
                    let chunk = ZeroizingByteBuf(cur.read_bytes()?);
                    if chunk.0.is_empty() {
                        break;
                    }
                    if out.0.len().saturating_add(chunk.0.len()) > max_bytes {
                        return Err(anyhow!(
                            "远端文件大小超过传输上限 ({} bytes)",
                            max_bytes
                        ));
                    }
                    offset = offset.saturating_add(chunk.0.len() as u64);
                    out.0.extend_from_slice(&chunk.0);
                }
                SSH_FXP_STATUS => {
                    let (code, msg) = cur.read_status_tail()?;
                    if code == SSH_FX_EOF {
                        break;
                    }
                    return Err(anyhow!(
                        "SFTP 读取远端文件失败 ({}): {}",
                        sftp_status_label(code),
                        msg
                    ));
                }
                other => return Err(anyhow!("SFTP READ 返回未预期包类型: {}", other)),
            }
            crate::storage::zeroize_slice(&mut resp.0);
        }
        Ok(std::mem::take(&mut out.0))
    }

    async fn lstat_mode(&mut self, remote_path: &str) -> Result<Option<u32>> {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(16 + remote_path.len());
        body.push(SSH_FXP_LSTAT);
        body.extend_from_slice(&req_id.to_be_bytes());
        write_sftp_bytes(&mut body, remote_path.as_bytes())?;
        self.send_packet(&body).await?;

        let resp = self.read_packet().await?;
        let mut cur = PacketCursor::new(&resp);
        let pkt_type = cur.read_u8()?;
        let resp_id = cur.read_u32()?;
        if resp_id != req_id {
            return Err(anyhow!("SFTP LSTAT 响应序号不匹配"));
        }
        match pkt_type {
            SSH_FXP_ATTRS => {
                let flags = cur.read_u32()?;
                if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
                    let _ = cur.read_u32()?;
                    let _ = cur.read_u32()?;
                }
                if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
                    let _ = cur.read_u32()?;
                    let _ = cur.read_u32()?;
                }
                if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
                    Ok(Some(cur.read_u32()?))
                } else {
                    Ok(None)
                }
            }
            SSH_FXP_STATUS => {
                let (code, msg) = cur.read_status_tail()?;
                if code == SSH_FX_NO_SUCH_FILE {
                    Ok(None)
                } else {
                    Err(anyhow!("SFTP LSTAT 失败 ({}): {}", sftp_status_label(code), msg))
                }
            }
            other => Err(anyhow!("SFTP LSTAT 返回未预期包类型: {}", other)),
        }
    }

    /// 对已打开文件句柄执行 `SSH_FXP_FSETSTAT` 精确写入权限位，绕过远端 `umask` 与覆写时 `OPEN` 忽略属性问题（修复 [HIGH-01]）
    async fn fsetstat_permissions(&mut self, handle: &[u8], mode: u32) -> Result<u32> {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(24 + handle.len());
        body.push(SSH_FXP_FSETSTAT);
        body.extend_from_slice(&req_id.to_be_bytes());
        write_sftp_bytes(&mut body, handle)?;
        body.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
        body.extend_from_slice(&mode.to_be_bytes());
        self.send_packet(&body).await?;

        let resp = self.read_packet().await?;
        let mut cur = PacketCursor::new(&resp);
        let pkt_type = cur.read_u8()?;
        let resp_id = cur.read_u32()?;
        if resp_id != req_id || pkt_type != SSH_FXP_STATUS {
            return Err(anyhow!("SFTP FSETSTAT 响应格式异常"));
        }
        let (code, msg) = cur.read_status_tail()?;
        if code == SSH_FX_OK || code == SSH_FX_OP_UNSUPPORTED {
            Ok(code)
        } else {
            Err(anyhow!(
                "SFTP 设置远端文件权限失败 ({}): {}",
                sftp_status_label(code),
                msg
            ))
        }
    }

    async fn setstat_permissions(&mut self, remote_path: &str, mode: u32) -> Result<()> {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(24 + remote_path.len());
        body.push(SSH_FXP_SETSTAT);
        body.extend_from_slice(&req_id.to_be_bytes());
        write_sftp_bytes(&mut body, remote_path.as_bytes())?;
        body.extend_from_slice(&SSH_FILEXFER_ATTR_PERMISSIONS.to_be_bytes());
        body.extend_from_slice(&mode.to_be_bytes());
        self.send_packet(&body).await?;

        let resp = self.read_packet().await?;
        let mut cur = PacketCursor::new(&resp);
        let pkt_type = cur.read_u8()?;
        let resp_id = cur.read_u32()?;
        if resp_id != req_id || pkt_type != SSH_FXP_STATUS {
            return Err(anyhow!("SFTP SETSTAT 响应格式异常"));
        }
        let (code, msg) = cur.read_status_tail()?;
        if code == SSH_FX_OK {
            Ok(())
        } else {
            Err(anyhow!(
                "SFTP 设置远端文件权限失败 ({}): {}",
                sftp_status_label(code),
                msg
            ))
        }
    }

    async fn remove_file_best_effort(&mut self, remote_path: &str) {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(16 + remote_path.len());
        body.push(SSH_FXP_REMOVE);
        body.extend_from_slice(&req_id.to_be_bytes());
        if write_sftp_bytes(&mut body, remote_path.as_bytes()).is_ok()
            && matches!(
                timeout(SFTP_CLOSE_TIMEOUT, self.send_packet(&body)).await,
                Ok(Ok(()))
            )
        {
            let _ = timeout(SFTP_CLOSE_TIMEOUT, self.read_packet()).await;
        }
    }

    async fn posix_rename(&mut self, old_path: &str, new_path: &str) -> Result<()> {
        let req_id = self.alloc_req_id();
        let mut body = Vec::with_capacity(32 + POSIX_RENAME_EXT.len() + old_path.len() + new_path.len());
        body.push(SSH_FXP_EXTENDED);
        body.extend_from_slice(&req_id.to_be_bytes());
        write_sftp_bytes(&mut body, POSIX_RENAME_EXT.as_bytes())?;
        write_sftp_bytes(&mut body, old_path.as_bytes())?;
        write_sftp_bytes(&mut body, new_path.as_bytes())?;
        self.send_packet(&body).await?;

        let resp = self.read_packet().await?;
        let mut cur = PacketCursor::new(&resp);
        let pkt_type = cur.read_u8()?;
        let resp_id = cur.read_u32()?;
        if resp_id != req_id || pkt_type != SSH_FXP_STATUS {
            return Err(anyhow!("SFTP POSIX_RENAME 响应格式异常"));
        }
        let (code, msg) = cur.read_status_tail()?;
        if code == SSH_FX_OK {
            Ok(())
        } else {
            Err(anyhow!(
                "SFTP 原子替换远端目标文件失败 ({}): {}",
                sftp_status_label(code),
                msg
            ))
        }
    }

    async fn finish(self) -> bool {
        Self::close_raw_channel(&self.channel).await
    }
}

fn build_remote_temp_path(remote_path: &str) -> Option<String> {
    let trimmed = remote_path.trim();
    if trimmed.is_empty()
        || trimmed.ends_with('/')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.ends_with("/.")
        || trimmed.ends_with("/..")
    {
        return None;
    }
    let id = Uuid::new_v4().simple().to_string();
    let suffix = &id[..12];
    match trimmed.rsplit_once('/') {
        Some(("", _)) => Some(format!("/.agentgate.tmp.{}", suffix)),
        Some((dir, _)) => Some(format!("{}/.agentgate.tmp.{}", dir, suffix)),
        None => Some(format!(".agentgate.tmp.{}", suffix)),
    }
}

/// 在已建立的 SSH 会话通道上执行 SFTP 文件上传（新建或覆盖写），并返回底层会话通道是否干净关闭
pub(crate) async fn sftp_upload_on_channel_checked(
    channel: Channel<client::Msg>,
    remote_path: &str,
    data: &[u8],
    permissions: Option<u32>,
    timeout_dur: Duration,
) -> (Result<usize>, bool) {
    if let Some(m) = permissions
        && m > MAX_POSIX_MODE
    {
        let healthy = SftpSession::close_raw_channel(&channel).await;
        return (
            Err(anyhow!(
                "远端文件权限位 mode 超出合法 POSIX 范围 (0..=0o7777): {}",
                m
            )),
            healthy,
        );
    }
    if data.len() > MAX_SFTP_TRANSFER_BYTES {
        let healthy = SftpSession::close_raw_channel(&channel).await;
        return (
            Err(anyhow!(
                "上传内容超过大小上限 ({} bytes)",
                MAX_SFTP_TRANSFER_BYTES
            )),
            healthy,
        );
    }
    match timeout(timeout_dur, async {
        let mut sftp = match SftpSession::init(channel).await {
            Ok(s) => s,
            Err(e) => return (Err(e), false),
        };

        // 优先在支持 `posix-rename@openssh.com` 的服务端上使用“同目录临时文件写入 -> FSETSTAT 权限 -> 原子替换”，
        // 避免大文件断流/超时导致原地 SSH_FXF_TRUNC 损毁远端原文件（修复 [HIGH-01]）
        if sftp.has_posix_rename
            && let Some(temp_path) = build_remote_temp_path(remote_path)
        {
            let existing_stat = sftp.lstat_mode(remote_path).await.ok().flatten();
            let target_is_symlink_or_special = existing_stat.is_some_and(|st_mode| {
                let ft = st_mode & S_IFMT;
                ft == S_IFLNK || (ft != 0 && ft != S_IFREG)
            });
            if !target_is_symlink_or_special {
                let preserved_mode = existing_stat
                    .map(|m| m & MAX_POSIX_MODE)
                    .filter(|&m| m != 0);
                let final_mode = permissions.or(preserved_mode);
                // 创建临时文件时固定使用私有可写权限 0o600，既防止写入期数据对外暴露，
                // 又避免 final_mode 为只读（如 0o400/0o444）时提前剥离写位导致 Windows OpenSSH / NFSv3 拒绝写入（修复 [MED-01]）
                let open_mode = if final_mode.is_some() {
                    Some(0o600)
                } else {
                    None
                };

                if let Ok(tmp_handle) = sftp
                    .open_file(
                        &temp_path,
                        SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL,
                        open_mode,
                    )
                    .await
                {
                    if let Err(e) = sftp.write_all_chunks(&tmp_handle, data).await {
                        sftp.close_handle(&tmp_handle).await;
                        sftp.remove_file_best_effort(&temp_path).await;
                        let healthy = sftp.finish().await;
                        return (Err(e), healthy);
                    }

                    let mut need_post_setstat = false;
                    if let Some(m) = final_mode {
                        match sftp.fsetstat_permissions(&tmp_handle, m).await {
                            Ok(SSH_FX_OK) => {}
                            Ok(SSH_FX_OP_UNSUPPORTED) => {
                                need_post_setstat = true;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                sftp.close_handle(&tmp_handle).await;
                                sftp.remove_file_best_effort(&temp_path).await;
                                let healthy = sftp.finish().await;
                                return (Err(e), healthy);
                            }
                        }
                    }
                    sftp.close_handle(&tmp_handle).await;

                    if need_post_setstat
                        && let Some(m) = final_mode
                        && let Err(e) = sftp.setstat_permissions(&temp_path, m).await
                    {
                        sftp.remove_file_best_effort(&temp_path).await;
                        let healthy = sftp.finish().await;
                        return (Err(e), healthy);
                    }

                    let rename_res = sftp.posix_rename(&temp_path, remote_path).await;
                    if let Err(e) = rename_res {
                        sftp.remove_file_best_effort(&temp_path).await;
                        let healthy = sftp.finish().await;
                        return (Err(e), healthy);
                    }
                    let healthy = sftp.finish().await;
                    return (Ok(data.len()), healthy);
                }
            }
        }

        // 回退路径（无 posix-rename 扩展、远端为符号链接/特殊文件、或父目录只读但目标文件可写）：
        // 先以私有可写模式打开并写完数据分块，再显式执行 SSH_FXP_FSETSTAT（及 SETSTAT 回退）落盘最终权限（修复 [HIGH-01] / [MED-01]）
        let fallback_open_mode = if permissions.is_some() {
            Some(0o600)
        } else {
            None
        };
        let handle = match sftp
            .open_file(
                remote_path,
                SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
                fallback_open_mode,
            )
            .await
        {
            Ok(h) => h,
            Err(e) => {
                let healthy = sftp.finish().await;
                return (Err(e), healthy);
            }
        };

        let write_res = sftp.write_all_chunks(&handle, data).await;
        if let Err(e) = write_res {
            sftp.close_handle(&handle).await;
            let healthy = sftp.finish().await;
            return (Err(e), healthy);
        }

        let mut need_post_setstat = false;
        if let Some(m) = permissions {
            match sftp.fsetstat_permissions(&handle, m).await {
                Ok(SSH_FX_OK) => {}
                Ok(SSH_FX_OP_UNSUPPORTED) => {
                    need_post_setstat = true;
                }
                Ok(_) => {}
                Err(e) => {
                    sftp.close_handle(&handle).await;
                    let healthy = sftp.finish().await;
                    return (Err(e), healthy);
                }
            }
        }
        sftp.close_handle(&handle).await;
        if need_post_setstat
            && let Some(m) = permissions
            && let Err(e) = sftp.setstat_permissions(remote_path, m).await
        {
            let healthy = sftp.finish().await;
            return (Err(e), healthy);
        }
        let healthy = sftp.finish().await;
        (Ok(data.len()), healthy)
    })
    .await
    {
        Ok(res) => res,
        Err(_) => (
            Err(anyhow!("SFTP 上传超时 (>{}s)", timeout_dur.as_secs())),
            false,
        ),
    }
}

/// 在已建立的 SSH 会话通道上执行 SFTP 文件上传（新建或覆盖写）
pub async fn sftp_upload_on_channel(
    channel: Channel<client::Msg>,
    remote_path: &str,
    data: &[u8],
    permissions: Option<u32>,
    timeout_dur: Duration,
) -> Result<usize> {
    sftp_upload_on_channel_checked(channel, remote_path, data, permissions, timeout_dur)
        .await
        .0
}

/// 在已建立的 SSH 会话通道上执行 SFTP 文件下载，并返回底层会话通道是否干净关闭
pub(crate) async fn sftp_download_on_channel_checked(
    channel: Channel<client::Msg>,
    remote_path: &str,
    max_bytes: usize,
    timeout_dur: Duration,
) -> (Result<Vec<u8>>, bool) {
    let effective_max = max_bytes.min(MAX_SFTP_TRANSFER_BYTES);
    match timeout(timeout_dur, async {
        let mut sftp = match SftpSession::init(channel).await {
            Ok(s) => s,
            Err(e) => return (Err(e), false),
        };
        let handle = match sftp.open_file(remote_path, SSH_FXF_READ, None).await {
            Ok(h) => h,
            Err(e) => {
                let healthy = sftp.finish().await;
                return (Err(e), healthy);
            }
        };
        let read_res = sftp.read_all_chunks(&handle, effective_max).await;
        sftp.close_handle(&handle).await;
        let healthy = sftp.finish().await;
        (read_res, healthy)
    })
    .await
    {
        Ok(res) => res,
        Err(_) => (
            Err(anyhow!("SFTP 下载超时 (>{}s)", timeout_dur.as_secs())),
            false,
        ),
    }
}

/// 在已建立的 SSH 会话通道上执行 SFTP 文件下载
pub async fn sftp_download_on_channel(
    channel: Channel<client::Msg>,
    remote_path: &str,
    max_bytes: usize,
    timeout_dur: Duration,
) -> Result<Vec<u8>> {
    sftp_download_on_channel_checked(channel, remote_path, max_bytes, timeout_dur)
        .await
        .0
}

fn write_sftp_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len: u32 = data
        .len()
        .try_into()
        .map_err(|_| anyhow!("SFTP 字段长度溢出"))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

struct PacketCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PacketCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| anyhow!("SFTP 数据包截断 (u8)"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let slice = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| anyhow!("SFTP 数据包截断 (u32)"))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        let slice = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or_else(|| anyhow!("SFTP 数据包截断 (bytes len={})", len))?;
        self.pos += len;
        Ok(slice.to_vec())
    }

    fn read_status_tail(&mut self) -> Result<(u32, String)> {
        let code = self.read_u32()?;
        let msg = if self.pos + 4 <= self.buf.len() {
            match self.read_bytes() {
                Ok(raw) => String::from_utf8_lossy(&raw).to_string(),
                Err(_) => sftp_status_label(code).to_string(),
            }
        } else {
            sftp_status_label(code).to_string()
        };
        Ok((code, msg))
    }
}

fn sftp_status_label(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "EOF",
        2 => "NO_SUCH_FILE",
        3 => "PERMISSION_DENIED",
        4 => "FAILURE",
        5 => "BAD_MESSAGE",
        6 => "NO_CONNECTION",
        7 => "CONNECTION_LOST",
        8 => "OP_UNSUPPORTED",
        _ => "UNKNOWN_ERROR",
    }
}

/// 供单元测试复用的内存 SFTP v3 服务端处理器状态机
#[cfg(test)]
pub(crate) mod mock_server {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    const SSH_FX_PERMISSION_DENIED: u32 = 3;
    const SSH_FX_FAILURE: u32 = 4;
    const SSH_FXP_RENAME: u8 = 18;

    pub(crate) struct MockSftpFs {
        pub files: Mutex<HashMap<String, Vec<u8>>>,
        pub permissions: Mutex<HashMap<String, u32>>,
        pub advertise_posix_rename: bool,
        pub strict_readonly_write_check: bool,
        pub fail_write_after_chunks: Mutex<Option<usize>>,
    }

    impl Default for MockSftpFs {
        fn default() -> Self {
            Self {
                files: Mutex::new(HashMap::new()),
                permissions: Mutex::new(HashMap::new()),
                advertise_posix_rename: true,
                strict_readonly_write_check: false,
                fail_write_after_chunks: Mutex::new(None),
            }
        }
    }

    struct OpenHandle {
        path: String,
    }

    pub(crate) struct MockSftpChannelState {
        fs: Arc<MockSftpFs>,
        buf: Vec<u8>,
        handles: HashMap<String, OpenHandle>,
        next_handle_id: u32,
        write_chunks_seen: usize,
    }

    impl MockSftpChannelState {
        pub fn new(fs: Arc<MockSftpFs>) -> Self {
            Self {
                fs,
                buf: Vec::new(),
                handles: HashMap::new(),
                next_handle_id: 1,
                write_chunks_seen: 0,
            }
        }

        /// 喂入来自客户端的 SFTP 字节流，返回需要回写给客户端的所有 SFTP 帧
        pub fn feed(&mut self, incoming: &[u8]) -> Vec<u8> {
            self.buf.extend_from_slice(incoming);
            let mut out = Vec::new();
            while self.buf.len() >= 4 {
                let len = u32::from_be_bytes([
                    self.buf[0],
                    self.buf[1],
                    self.buf[2],
                    self.buf[3],
                ]) as usize;
                if self.buf.len() < 4 + len {
                    break;
                }
                let pkt = self.buf[4..4 + len].to_vec();
                self.buf.drain(..4 + len);
                let resp = self.handle_packet(&pkt);
                let rlen = resp.len() as u32;
                out.extend_from_slice(&rlen.to_be_bytes());
                out.extend_from_slice(&resp);
            }
            out
        }

        fn parse_attr_permissions(cur: &mut PacketCursor<'_>) -> Option<u32> {
            let flags = cur.read_u32().ok()?;
            if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
                let _ = cur.read_u32().ok()?;
                let _ = cur.read_u32().ok()?;
            }
            if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
                let _ = cur.read_u32().ok()?;
                let _ = cur.read_u32().ok()?;
            }
            if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
                cur.read_u32().ok()
            } else {
                None
            }
        }

        fn handle_packet(&mut self, pkt: &[u8]) -> Vec<u8> {
            let mut cur = PacketCursor::new(pkt);
            let Ok(pkt_type) = cur.read_u8() else {
                return build_status(0, SSH_FX_FAILURE, "bad packet");
            };
            if pkt_type == SSH_FXP_INIT {
                let mut r = Vec::with_capacity(64);
                r.push(SSH_FXP_VERSION);
                r.extend_from_slice(&SFTP_PROTOCOL_VERSION.to_be_bytes());
                if self.fs.advertise_posix_rename {
                    let _ = write_sftp_bytes(&mut r, POSIX_RENAME_EXT.as_bytes());
                    let _ = write_sftp_bytes(&mut r, b"1");
                }
                return r;
            }
            let Ok(req_id) = cur.read_u32() else {
                return build_status(0, SSH_FX_FAILURE, "missing req_id");
            };

            match pkt_type {
                SSH_FXP_OPEN => {
                    let path_bytes = cur.read_bytes().unwrap_or_default();
                    let path = String::from_utf8_lossy(&path_bytes).to_string();
                    let pflags = cur.read_u32().unwrap_or(0);
                    let open_perm = Self::parse_attr_permissions(&mut cur);
                    let mut files = self.fs.files.lock().unwrap();
                    let mut perms = self.fs.permissions.lock().unwrap();
                    let existed = files.contains_key(&path);
                    if (pflags & SSH_FXF_WRITE) != 0 {
                        if (pflags & SSH_FXF_EXCL) != 0 && existed {
                            return build_status(req_id, SSH_FX_FAILURE, "file already exists");
                        }
                        if (pflags & SSH_FXF_TRUNC) != 0 || !existed {
                            files.insert(path.clone(), Vec::new());
                        }
                        // 真实 OpenSSH sftp-server 行为：仅在新建文件时应用 OPEN attrs（且受 0022 umask 掩码裁剪），覆写已有文件时忽略 OPEN attrs
                        if !existed {
                            let initial_mode = open_perm.unwrap_or(0o666) & !0o022;
                            perms.insert(path.clone(), S_IFREG | (initial_mode & MAX_POSIX_MODE));
                        }
                    } else if !existed {
                        return build_status(
                            req_id,
                            SSH_FX_NO_SUCH_FILE,
                            &format!("no such file: {}", path),
                        );
                    }
                    let hid = format!("h{}", self.next_handle_id);
                    self.next_handle_id += 1;
                    self.handles.insert(hid.clone(), OpenHandle { path });
                    let mut r = Vec::new();
                    r.push(SSH_FXP_HANDLE);
                    r.extend_from_slice(&req_id.to_be_bytes());
                    let _ = write_sftp_bytes(&mut r, hid.as_bytes());
                    r
                }
                SSH_FXP_LSTAT => {
                    let path_bytes = cur.read_bytes().unwrap_or_default();
                    let path = String::from_utf8_lossy(&path_bytes).to_string();
                    let files = self.fs.files.lock().unwrap();
                    let Some(content) = files.get(&path) else {
                        return build_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file");
                    };
                    let perms = self.fs.permissions.lock().unwrap();
                    let mode = perms.get(&path).copied().unwrap_or(S_IFREG | 0o644);
                    let mut r = Vec::new();
                    r.push(SSH_FXP_ATTRS);
                    r.extend_from_slice(&req_id.to_be_bytes());
                    r.extend_from_slice(
                        &(SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS).to_be_bytes(),
                    );
                    r.extend_from_slice(&(content.len() as u64).to_be_bytes());
                    r.extend_from_slice(&mode.to_be_bytes());
                    r
                }
                SSH_FXP_FSETSTAT => {
                    let hid_b = cur.read_bytes().unwrap_or_default();
                    let hid = String::from_utf8_lossy(&hid_b).to_string();
                    let new_perm = Self::parse_attr_permissions(&mut cur);
                    let Some(open) = self.handles.get(&hid) else {
                        return build_status(req_id, SSH_FX_FAILURE, "invalid handle");
                    };
                    if self.fs.strict_readonly_write_check {
                        let cur_mode = self
                            .fs
                            .permissions
                            .lock()
                            .unwrap()
                            .get(&open.path)
                            .copied()
                            .unwrap_or(S_IFREG | 0o600);
                        if (cur_mode & 0o200) == 0 {
                            return build_status(
                                req_id,
                                SSH_FX_PERMISSION_DENIED,
                                "handle target is read-only",
                            );
                        }
                    }
                    if let Some(m) = new_perm {
                        let mut perms = self.fs.permissions.lock().unwrap();
                        let ft = perms
                            .get(&open.path)
                            .map(|prev| prev & S_IFMT)
                            .filter(|&ft| ft != 0)
                            .unwrap_or(S_IFREG);
                        perms.insert(open.path.clone(), ft | (m & MAX_POSIX_MODE));
                    }
                    build_status(req_id, SSH_FX_OK, "ok")
                }
                SSH_FXP_SETSTAT => {
                    let path_bytes = cur.read_bytes().unwrap_or_default();
                    let path = String::from_utf8_lossy(&path_bytes).to_string();
                    let new_perm = Self::parse_attr_permissions(&mut cur);
                    let files = self.fs.files.lock().unwrap();
                    if !files.contains_key(&path) {
                        return build_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file");
                    }
                    if let Some(m) = new_perm {
                        let mut perms = self.fs.permissions.lock().unwrap();
                        let ft = perms
                            .get(&path)
                            .map(|prev| prev & S_IFMT)
                            .filter(|&ft| ft != 0)
                            .unwrap_or(S_IFREG);
                        perms.insert(path, ft | (m & MAX_POSIX_MODE));
                    }
                    build_status(req_id, SSH_FX_OK, "ok")
                }
                SSH_FXP_REMOVE => {
                    let path_bytes = cur.read_bytes().unwrap_or_default();
                    let path = String::from_utf8_lossy(&path_bytes).to_string();
                    let mut files = self.fs.files.lock().unwrap();
                    let mut perms = self.fs.permissions.lock().unwrap();
                    if files.remove(&path).is_some() {
                        perms.remove(&path);
                        build_status(req_id, SSH_FX_OK, "removed")
                    } else {
                        build_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file")
                    }
                }
                SSH_FXP_RENAME => {
                    let old_path =
                        String::from_utf8_lossy(&cur.read_bytes().unwrap_or_default()).to_string();
                    let new_path =
                        String::from_utf8_lossy(&cur.read_bytes().unwrap_or_default()).to_string();
                    let mut files = self.fs.files.lock().unwrap();
                    let mut perms = self.fs.permissions.lock().unwrap();
                    if files.contains_key(&new_path) {
                        return build_status(req_id, SSH_FX_FAILURE, "target exists");
                    }
                    let Some(content) = files.remove(&old_path) else {
                        return build_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file");
                    };
                    let perm = perms.remove(&old_path).unwrap_or(S_IFREG | 0o644);
                    files.insert(new_path.clone(), content);
                    perms.insert(new_path, perm);
                    build_status(req_id, SSH_FX_OK, "renamed")
                }
                SSH_FXP_EXTENDED => {
                    let ext_name =
                        String::from_utf8_lossy(&cur.read_bytes().unwrap_or_default()).to_string();
                    if ext_name == POSIX_RENAME_EXT && self.fs.advertise_posix_rename {
                        let old_path =
                            String::from_utf8_lossy(&cur.read_bytes().unwrap_or_default())
                                .to_string();
                        let new_path =
                            String::from_utf8_lossy(&cur.read_bytes().unwrap_or_default())
                                .to_string();
                        let mut files = self.fs.files.lock().unwrap();
                        let mut perms = self.fs.permissions.lock().unwrap();
                        let Some(content) = files.remove(&old_path) else {
                            return build_status(req_id, SSH_FX_NO_SUCH_FILE, "no such file");
                        };
                        let perm = perms.remove(&old_path).unwrap_or(S_IFREG | 0o644);
                        files.insert(new_path.clone(), content);
                        perms.insert(new_path, perm);
                        build_status(req_id, SSH_FX_OK, "posix renamed")
                    } else {
                        build_status(req_id, SSH_FX_OP_UNSUPPORTED, "unsupported ext")
                    }
                }
                SSH_FXP_WRITE => {
                    let hid_b = cur.read_bytes().unwrap_or_default();
                    let hid = String::from_utf8_lossy(&hid_b).to_string();
                    let off_hi = cur.read_u32().unwrap_or(0) as u64;
                    let off_lo = cur.read_u32().unwrap_or(0) as u64;
                    let offset = ((off_hi << 32) | off_lo) as usize;
                    let data = cur.read_bytes().unwrap_or_default();
                    let Some(open) = self.handles.get(&hid) else {
                        return build_status(req_id, SSH_FX_FAILURE, "invalid handle");
                    };
                    if self.fs.strict_readonly_write_check {
                        let cur_mode = self
                            .fs
                            .permissions
                            .lock()
                            .unwrap()
                            .get(&open.path)
                            .copied()
                            .unwrap_or(S_IFREG | 0o600);
                        if (cur_mode & 0o200) == 0 {
                            return build_status(
                                req_id,
                                SSH_FX_PERMISSION_DENIED,
                                "handle target is read-only",
                            );
                        }
                    }
                    if let Some(limit) = *self.fs.fail_write_after_chunks.lock().unwrap()
                        && self.write_chunks_seen >= limit
                    {
                        return build_status(req_id, SSH_FX_FAILURE, "injected mid-stream failure");
                    }
                    self.write_chunks_seen += 1;
                    let mut files = self.fs.files.lock().unwrap();
                    let buf = files.entry(open.path.clone()).or_default();
                    if buf.len() < offset + data.len() {
                        buf.resize(offset + data.len(), 0);
                    }
                    buf[offset..offset + data.len()].copy_from_slice(&data);
                    build_status(req_id, SSH_FX_OK, "ok")
                }
                SSH_FXP_READ => {
                    let hid_b = cur.read_bytes().unwrap_or_default();
                    let hid = String::from_utf8_lossy(&hid_b).to_string();
                    let off_hi = cur.read_u32().unwrap_or(0) as u64;
                    let off_lo = cur.read_u32().unwrap_or(0) as u64;
                    let offset = ((off_hi << 32) | off_lo) as usize;
                    let req_len = cur.read_u32().unwrap_or(32768) as usize;
                    let Some(open) = self.handles.get(&hid) else {
                        return build_status(req_id, SSH_FX_FAILURE, "invalid handle");
                    };
                    if self.fs.strict_readonly_write_check {
                        let cur_mode = self
                            .fs
                            .permissions
                            .lock()
                            .unwrap()
                            .get(&open.path)
                            .copied()
                            .unwrap_or(S_IFREG | 0o600);
                        if (cur_mode & 0o200) == 0 {
                            return build_status(
                                req_id,
                                SSH_FX_PERMISSION_DENIED,
                                "handle target is read-only",
                            );
                        }
                    }
                    let files = self.fs.files.lock().unwrap();
                    let Some(buf) = files.get(&open.path) else {
                        return build_status(req_id, SSH_FX_NO_SUCH_FILE, "missing");
                    };
                    if offset >= buf.len() {
                        return build_status(req_id, SSH_FX_EOF, "eof");
                    }
                    let end = (offset + req_len).min(buf.len());
                    let mut r = Vec::new();
                    r.push(SSH_FXP_DATA);
                    r.extend_from_slice(&req_id.to_be_bytes());
                    let _ = write_sftp_bytes(&mut r, &buf[offset..end]);
                    r
                }
                SSH_FXP_CLOSE => {
                    let hid_b = cur.read_bytes().unwrap_or_default();
                    let hid = String::from_utf8_lossy(&hid_b).to_string();
                    self.handles.remove(&hid);
                    build_status(req_id, SSH_FX_OK, "closed")
                }
                _ => build_status(req_id, SSH_FX_FAILURE, "unsupported"),
            }
        }
    }

    fn build_status(req_id: u32, code: u32, msg: &str) -> Vec<u8> {
        let mut r = Vec::new();
        r.push(SSH_FXP_STATUS);
        r.extend_from_slice(&req_id.to_be_bytes());
        r.extend_from_slice(&code.to_be_bytes());
        let _ = write_sftp_bytes(&mut r, msg.as_bytes());
        let _ = write_sftp_bytes(&mut r, b"en");
        r
    }
}

#[cfg(test)]
mod tests {
    use super::mock_server::{MockSftpChannelState, MockSftpFs};
    use super::*;
    use russh::keys::ssh_key::{Algorithm, PrivateKey};
    use russh::server::{self, Auth, Msg as ServerMsg, Session as ServerSession};
    use bytes::Bytes;
    use russh::ChannelId;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    struct SftpTestServer {
        fs: Arc<MockSftpFs>,
        sftp_states: HashMap<ChannelId, MockSftpChannelState>,
    }

    impl server::Handler for SftpTestServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "sftp_user" && password == "sftp_pass" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<ServerMsg>,
            reply: server::ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            drop(channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if name == "sftp" {
                self.sftp_states
                    .insert(channel, MockSftpChannelState::new(self.fs.clone()));
                let _ = session.channel_success(channel);
            } else {
                let _ = session.channel_failure(channel);
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if let Some(st) = self.sftp_states.get_mut(&channel) {
                let resp = st.feed(data);
                if !resp.is_empty() {
                    let _ = session.handle().data(channel, Bytes::from(resp)).await;
                }
            }
            Ok(())
        }
    }

    struct PermissiveClient;
    impl client::Handler for PermissiveClient {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _server_public_key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn test_sftp_v3_upload_download_multichunk_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let cfg = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let fs = Arc::new(MockSftpFs::default());
        let fs_srv = fs.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let c = cfg.clone();
                let f = fs_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        SftpTestServer {
                            fs: f,
                            sftp_states: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", port),
            PermissiveClient,
        )
        .await
        .expect("connect");
        assert!(
            handle
                .authenticate_password("sftp_user", "sftp_pass")
                .await
                .expect("auth")
                .success()
        );

        // 1. 多分块二进制文件上传与下载（100 KiB > 3 个 32 KiB 块）
        let payload: Vec<u8> = (0..(100 * 1024)).map(|i| (i % 251) as u8).collect();
        let ch_up = handle.channel_open_session().await.expect("ch_up");
        let written = sftp_upload_on_channel(
            ch_up,
            "/tmp/blob.bin",
            &payload,
            Some(0o644),
            Duration::from_secs(10),
        )
        .await
        .expect("upload 100 KiB");
        assert_eq!(written, payload.len());

        let ch_down = handle.channel_open_session().await.expect("ch_down");
        let downloaded = sftp_download_on_channel(
            ch_down,
            "/tmp/blob.bin",
            MAX_SFTP_TRANSFER_BYTES,
            Duration::from_secs(10),
        )
        .await
        .expect("download 100 KiB");
        assert_eq!(downloaded, payload);

        // 2. 空文件上传与下载
        let ch_empty_up = handle.channel_open_session().await.expect("ch_empty_up");
        let empty_written =
            sftp_upload_on_channel(ch_empty_up, "/tmp/empty.txt", b"", None, Duration::from_secs(5))
                .await
                .expect("upload empty");
        assert_eq!(empty_written, 0);
        let ch_empty_down = handle.channel_open_session().await.expect("ch_empty_down");
        let empty_read =
            sftp_download_on_channel(ch_empty_down, "/tmp/empty.txt", 1024, Duration::from_secs(5))
                .await
                .expect("download empty");
        assert!(empty_read.is_empty());

        // 3. 不存在的远端文件必须返回 NO_SUCH_FILE 错误
        let ch_missing = handle.channel_open_session().await.expect("ch_missing");
        let err = sftp_download_on_channel(
            ch_missing,
            "/tmp/does-not-exist.txt",
            1024,
            Duration::from_secs(5),
        )
        .await
        .expect_err("missing file must fail");
        assert!(err.to_string().contains("NO_SUCH_FILE"));

        // 4. 超过 max_bytes 限制必须拒绝以防 OOM
        let ch_cap = handle.channel_open_session().await.expect("ch_cap");
        let cap_err = sftp_download_on_channel(ch_cap, "/tmp/blob.bin", 1024, Duration::from_secs(5))
            .await
            .expect_err("oversized file must fail");
        assert!(cap_err.to_string().contains("超过传输上限"));
    }

    struct FloodBeforeSuccessSftpServer;

    impl server::Handler for FloodBeforeSuccessSftpServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<ServerMsg>,
            reply: server::ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            drop(channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            _name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let handle = session.handle();
            // 不发送 ChannelMsg::Success，直接连续喷射超过 MAX_SFTP_PRE_SUCCESS_BUF_LEN 的 16 KiB 数据帧
            tokio::spawn(async move {
                let chunk = Bytes::from(vec![0x5Au8; 16 * 1024]);
                for _ in 0..32 {
                    if handle.data(channel, chunk.clone()).await.is_err() {
                        break;
                    }
                }
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_sftp_init_aborts_on_unbounded_pre_success_flood() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind flood");
        let port = listener.local_addr().unwrap().port();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("keygen");
        let cfg = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let _ = server::run_stream(cfg, socket, FloodBeforeSuccessSftpServer).await;
            }
        });

        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", port),
            PermissiveClient,
        )
        .await
        .expect("connect");
        assert!(handle.authenticate_password("u", "p").await.unwrap().success());

        let ch = handle.channel_open_session().await.expect("open ch");
        let err = sftp_download_on_channel(ch, "/etc/hosts", 4096, Duration::from_secs(5))
            .await
            .expect_err("flood before CHANNEL_SUCCESS must abort");
        assert!(
            err.to_string().contains("超出安全上限"),
            "unexpected error: {}",
            err
        );
    }

    async fn spawn_sftp_srv(fs: Arc<MockSftpFs>) -> client::Handle<PermissiveClient> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let cfg = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let c = cfg.clone();
                let f = fs.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        SftpTestServer {
                            fs: f,
                            sftp_states: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", port),
            PermissiveClient,
        )
        .await
        .expect("connect");
        assert!(
            handle
                .authenticate_password("sftp_user", "sftp_pass")
                .await
                .unwrap()
                .success()
        );
        handle
    }

    #[tokio::test]
    async fn test_sftp_overwrite_enforces_fsetstat_mode_and_preserves_target_on_midstream_error() {

        // 1. 支持 posix-rename@openssh.com 的服务端：覆写已有 0644 文件为 0600 必须精确生效，且中途失败不损毁原文件也不留临时文件
        let fs_posix = Arc::new(MockSftpFs::default());
        let handle = spawn_sftp_srv(fs_posix.clone()).await;

        let ch1 = handle.channel_open_session().await.unwrap();
        sftp_upload_on_channel(
            ch1,
            "/etc/app/secret.env",
            b"OLD_GOOD_CONFIG=1\n",
            Some(0o644),
            Duration::from_secs(5),
        )
        .await
        .expect("initial upload");
        assert_eq!(
            fs_posix.permissions.lock().unwrap().get("/etc/app/secret.env").copied().map(|m| m & 0o7777),
            Some(0o644)
        );

        // 覆写为 0600（模拟真实 OpenSSH OPEN 忽略已有文件 attrs，验证 FSETSTAT + 原子替换）
        let ch2 = handle.channel_open_session().await.unwrap();
        sftp_upload_on_channel(
            ch2,
            "/etc/app/secret.env",
            b"UPDATED_SECRET=42\n",
            Some(0o600),
            Duration::from_secs(5),
        )
        .await
        .expect("overwrite with 0600");
        assert_eq!(
            fs_posix.permissions.lock().unwrap().get("/etc/app/secret.env").copied().map(|m| m & 0o7777),
            Some(0o600),
            "overwriting existing 0644 file with mode 0600 must tighten permissions to 0600"
        );
        assert_eq!(
            fs_posix.files.lock().unwrap().get("/etc/app/secret.env").map(Vec::as_slice),
            Some(&b"UPDATED_SECRET=42\n"[..])
        );

        // 注入第 2 个分块写入失败：验证原文件未被截断损毁且无残留临时文件
        *fs_posix.fail_write_after_chunks.lock().unwrap() = Some(1);
        let big_payload = vec![b'Z'; SFTP_CHUNK_SIZE * 2 + 128];
        let ch3 = handle.channel_open_session().await.unwrap();
        let err = sftp_upload_on_channel(
            ch3,
            "/etc/app/secret.env",
            &big_payload,
            Some(0o600),
            Duration::from_secs(5),
        )
        .await
        .expect_err("mid-stream write failure must return error");
        assert!(err.to_string().contains("injected mid-stream failure"));
        {
            let files = fs_posix.files.lock().unwrap();
            assert_eq!(
                files.get("/etc/app/secret.env").map(Vec::as_slice),
                Some(&b"UPDATED_SECRET=42\n"[..]),
                "original remote file must remain intact after mid-stream failure"
            );
            assert!(
                !files.keys().any(|k| k.contains(".agentgate.tmp.")),
                "temp file must be cleaned up on failure: {:?}",
                files.keys().collect::<Vec<_>>()
            );
        }

        // 2. 不支持 posix-rename 的服务端（直接覆写回退路径）：覆写已有 0644 文件为 0600 同样必须通过 FSETSTAT 生效
        let fs_legacy = Arc::new(MockSftpFs {
            advertise_posix_rename: false,
            ..Default::default()
        });
        fs_legacy
            .files
            .lock()
            .unwrap()
            .insert("/var/legacy.key".to_string(), b"old".to_vec());
        fs_legacy
            .permissions
            .lock()
            .unwrap()
            .insert("/var/legacy.key".to_string(), S_IFREG | 0o644);
        let handle_legacy = spawn_sftp_srv(fs_legacy.clone()).await;

        let ch4 = handle_legacy.channel_open_session().await.unwrap();
        sftp_upload_on_channel(
            ch4,
            "/var/legacy.key",
            b"new-secret",
            Some(0o600),
            Duration::from_secs(5),
        )
        .await
        .expect("legacy overwrite with 0600");
        assert_eq!(
            fs_legacy.permissions.lock().unwrap().get("/var/legacy.key").copied().map(|m| m & 0o7777),
            Some(0o600),
            "fallback direct overwrite must still enforce mode via FSETSTAT"
        );

        // 3. 超出 0o7777 范围的 mode 必须被拒绝
        let ch5 = handle_legacy.channel_open_session().await.unwrap();
        let bad_mode = sftp_upload_on_channel(
            ch5,
            "/var/bad.key",
            b"x",
            Some(0o10000),
            Duration::from_secs(5),
        )
        .await
        .expect_err("out-of-range mode must fail");
        assert!(bad_mode.to_string().contains("0o7777"));
    }

    #[tokio::test]
    async fn test_sftp_readonly_mode_upload_and_read_buf_capacity_zeroization() {
        // 1. 验证 [MED-03]：consume_and_zeroize_prefix 必须抹除已消费及平移后的 [new_len..old_len] 容量区
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"HEAD_CANARY_PRIVATE_KEY_PAYLOAD_TAIL123");
        let old_len = buf.len();
        let prefix_len = b"HEAD_CANARY_PRIVATE_KEY_PAYLOAD_".len();
        consume_and_zeroize_prefix(&mut buf, prefix_len);
        assert_eq!(&buf[..], b"TAIL123");
        // SAFETY: 仅在测试中只读检查同一 Vec 已分配且刚由 zeroize_slice 写过的 [buf.len()..old_len] 字节均已清零
        let spare = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(buf.len()), old_len - buf.len())
        };
        assert!(
            spare.iter().all(|&b| b == 0),
            "consumed spare capacity must be zeroized, got {:?}",
            spare
        );

        // 2. 验证 [MED-01]：在严格校验写权限的服务端（模拟 Windows OpenSSH / NFSv3）上传 0o400 只读文件及覆写既有 0o444 文件
        for advertise_posix_rename in [true, false] {
            let fs_strict = Arc::new(MockSftpFs {
                advertise_posix_rename,
                strict_readonly_write_check: true,
                ..Default::default()
            });
            if advertise_posix_rename {
                fs_strict
                    .files
                    .lock()
                    .unwrap()
                    .insert("/etc/ssl/readonly.crt".to_string(), b"OLD_CERT".to_vec());
                fs_strict
                    .permissions
                    .lock()
                    .unwrap()
                    .insert("/etc/ssl/readonly.crt".to_string(), S_IFREG | 0o444);
            }
            let handle = spawn_sftp_srv(fs_strict.clone()).await;

            // 新建 0o400 只读私钥文件
            let ch_new = handle.channel_open_session().await.unwrap();
            sftp_upload_on_channel(
                ch_new,
                "/etc/ssl/id_ed25519",
                b"PRIVATE_KEY_0400",
                Some(0o400),
                Duration::from_secs(5),
            )
            .await
            .expect("0o400 upload must succeed on strict readonly-enforcing SFTP server");
            assert_eq!(
                fs_strict
                    .permissions
                    .lock()
                    .unwrap()
                    .get("/etc/ssl/id_ed25519")
                    .copied()
                    .map(|m| m & 0o7777),
                Some(0o400)
            );

            if advertise_posix_rename {
                // 原子覆写既有 0o444 只读证书并保持 0o444 权限
                let ch_ov = handle.channel_open_session().await.unwrap();
                sftp_upload_on_channel(
                    ch_ov,
                    "/etc/ssl/readonly.crt",
                    b"NEW_CERT_0444",
                    None,
                    Duration::from_secs(5),
                )
                .await
                .expect("atomic overwrite preserving 0o444 must succeed");
                assert_eq!(
                    fs_strict
                        .files
                        .lock()
                        .unwrap()
                        .get("/etc/ssl/readonly.crt")
                        .map(Vec::as_slice),
                    Some(&b"NEW_CERT_0444"[..])
                );
                assert_eq!(
                    fs_strict
                        .permissions
                        .lock()
                        .unwrap()
                        .get("/etc/ssl/readonly.crt")
                        .copied()
                        .map(|m| m & 0o7777),
                    Some(0o444)
                );
            }
        }
    }
}
