//! Observe a single response without changing either copy loop or cancelling
//! a pending read. No application content escapes these short-lived adapters.
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode};
use proxy_core::{MyAsyncReadExt, MyAsyncWriteExt, ProxyError};
use proxy_routing::access::{Class, ObservationGuard};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

const RESPONSE: Duration = Duration::from_secs(5);
const DNS_RESPONSE: Duration = Duration::from_millis(2500);
const OBSERVE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct DnsFrame {
    bytes: Vec<u8>,
    done: bool,
}

impl DnsFrame {
    fn push(&mut self, data: &[u8]) -> Option<Message> {
        if self.done {
            return None;
        }
        // Bound passive parsing separately from forwarding. Do not copy
        // subsequent pipelined requests or hold packet contents in history.
        let take = data.len().min(8194 - self.bytes.len());
        self.bytes.extend_from_slice(&data[..take]);
        let [a, b, body @ ..] = self.bytes.as_slice() else {
            return None;
        };
        let len = usize::from(u16::from_be_bytes([*a, *b]));
        if len > 8192 {
            self.done = true;
            self.bytes = Vec::new();
            return None;
        }
        let message = Message::from_vec(body.get(..len)?).ok();
        self.done = true;
        self.bytes = Vec::new();
        message
    }
}

#[derive(Default)]
struct QueryMatch {
    salt: RandomState,
    expected: OnceLock<(u16, u64)>,
}

pub(super) struct Watch {
    http_request: bool,
    sent: OnceLock<Instant>,
    first: OnceLock<Instant>,
    continued: AtomicBool,
    writing: AtomicBool,
    last_upload: AtomicU64,
    query: Option<Box<QueryMatch>>,
    changed: Notify,
    finished: AtomicBool,
}

impl Watch {
    pub fn new(class: Class, http_request: bool) -> Self {
        Self {
            query: (class == Class::Dns).then(Box::default),
            finished: AtomicBool::new(false),
            http_request,
            sent: OnceLock::new(),
            first: OnceLock::new(),
            continued: AtomicBool::new(false),
            writing: AtomicBool::new(false),
            last_upload: AtomicU64::new(0),
            changed: Notify::new(),
        }
    }

    pub fn reader<R>(&self, inner: R) -> ClientReader<'_, R> {
        ClientReader {
            inner,
            watch: self,
            frame: DnsFrame::default(),
        }
    }

    pub fn writer<W>(&self, inner: W) -> ClientWriter<'_, W> {
        ClientWriter {
            inner,
            watch: self,
            frame: DnsFrame::default(),
        }
    }

    pub fn uploaded(&self) {
        if self.finished.load(Ordering::Relaxed)
            || self
                .query
                .as_ref()
                .is_some_and(|q| q.expected.get().is_none())
        {
            return;
        }
        let sent = self.sent.get_or_init(|| {
            self.changed.notify_one();
            Instant::now()
        });
        self.last_upload
            .store(sent.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn received(&self) {
        if self.sent.get().is_none() {
            return;
        }
        if self.first.set(Instant::now()).is_err() {
            self.continued.store(true, Ordering::Relaxed);
        }
        self.changed.notify_one();
    }

    async fn wait(&self) {
        let limit = Instant::now() + OBSERVE;
        loop {
            let until = match (self.sent.get(), self.first.get()) {
                (None, _) => limit,
                (Some(sent), None) if self.query.is_some() => *sent + DNS_RESPONSE,
                (Some(sent), None) => *sent + RESPONSE,
                (_, Some(_)) if self.query.is_some() || self.continued.load(Ordering::Relaxed) => {
                    return;
                }
                (_, Some(at)) => *at + RESPONSE,
            };
            tokio::select! {
                biased;
                _ = self.changed.notified() => {},
                _ = sleep_until(until.min(limit)) => return,
            }
        }
    }

    fn settle(&self, guard: ObservationGuard, result: Option<&proxy_core::Result<()>>) {
        self.finished.store(true, Ordering::Relaxed);
        if let Some(Err(ProxyError::Relay {
            direction: "server->client",
            source,
        })) = result
        {
            let invalid = match source.as_ref() {
                ProxyError::CodecRead { source } | ProxyError::ProtocolIo { source, .. } => {
                    source.kind() == io::ErrorKind::InvalidData
                }
                ProxyError::Crypto { .. }
                | ProxyError::CheckSum { .. }
                | ProxyError::Protocol { .. }
                | ProxyError::MaxSize { .. } => true,
                _ => false,
            };
            if invalid {
                guard.invalid_record();
                return;
            }
        }
        let Some(sent) = self.sent.get() else {
            return;
        };
        if self.writing.load(Ordering::Relaxed) {
            return;
        }
        let dns = self.query.is_some();
        let expired = sent.elapsed() >= if dns { DNS_RESPONSE } else { RESPONSE };
        let uploading = self.last_upload.load(Ordering::Relaxed) > 1000;
        // Do not turn a suspended process or a delayed executor into a burst
        // of simultaneous network failures.
        let waited = self.first.get().unwrap_or(sent).elapsed();
        if result.is_none()
            && waited > if dns { DNS_RESPONSE } else { RESPONSE } + Duration::from_secs(1)
        {
            return;
        }
        if let Some(first) = self.first.get() {
            if !dns
                && !self.continued.load(Ordering::Relaxed)
                && first.elapsed() >= RESPONSE
                && !uploading
            {
                guard.stalled();
            } else if dns
                || self.continued.load(Ordering::Relaxed)
                || matches!(result, Some(Ok(())))
            {
                guard.success(first.duration_since(*sent).as_millis() as u64);
            }
        } else if !uploading {
            if let Some(Err(ProxyError::Relay {
                direction: "server->client",
                source,
            })) = result
            {
                let read_timeout = matches!(source.as_ref(), ProxyError::CodecRead { source }
                    | ProxyError::ProtocolIo { source, .. } if source.kind() == io::ErrorKind::TimedOut);
                if read_timeout {
                    guard.timeout(true);
                }
            } else if result.is_none() && expired {
                if dns || self.http_request {
                    guard.timeout(false);
                } else {
                    guard.stalled();
                }
            }
        }
    }

    pub async fn forward(
        &self,
        guard: ObservationGuard,
        mut transfer: std::pin::Pin<&mut impl Future<Output = proxy_core::Result<()>>>,
    ) -> proxy_core::Result<()> {
        tokio::select! {
            biased;
            result = &mut transfer => {
                self.settle(guard, Some(&result));
                result
            }
            _ = self.wait() => {
                self.settle(guard, None);
                transfer.await
            }
        }
    }
}

pub(super) struct ClientReader<'a, R> {
    inner: R,
    watch: &'a Watch,
    frame: DnsFrame,
}

impl<R: MyAsyncReadExt + Send> MyAsyncReadExt for ClientReader<'_, R> {
    async fn read_u32(&mut self) -> io::Result<u32> {
        self.inner.read_u32().await
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_exact(buf).await
    }

    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf).await?;
        if let Some(query) = &self.watch.query
            && !self.watch.finished.load(Ordering::Relaxed)
            && let Some(request) = self.frame.push(&buf[..read])
            && request.metadata.message_type == MessageType::Query
            && request.metadata.op_code == OpCode::Query
            && let [question] = request.queries.as_slice()
        {
            let _ = query
                .expected
                .set((request.metadata.id, query.salt.hash_one(question)));
        }
        Ok(read)
    }
}

pub(super) struct ClientWriter<'a, W> {
    inner: W,
    watch: &'a Watch,
    frame: DnsFrame,
}

impl<W: MyAsyncWriteExt + Send> MyAsyncWriteExt for ClientWriter<'_, W> {
    async fn write_u32(&mut self, value: u32) -> io::Result<()> {
        self.inner.write_u32(value).await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }

    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.watch.finished.load(Ordering::Relaxed) {
            return self.inner.write_all(data).await;
        }
        self.watch.writing.store(true, Ordering::Relaxed);
        self.inner.write_all(data).await?;
        self.watch.writing.store(false, Ordering::Relaxed);
        if let Some(query) = &self.watch.query {
            if let Some((id, question)) = query.expected.get()
                && let Some(reply) = self.frame.push(data)
                && reply.metadata.message_type == MessageType::Response
                && reply.metadata.op_code == OpCode::Query
                && reply.metadata.id == *id
                && !reply.metadata.truncation
                && let [answer] = reply.queries.as_slice()
                && query.salt.hash_one(answer) == *question
            {
                self.watch.received();
            }
        } else if !data.is_empty() && !self.watch.continued.load(Ordering::Relaxed) {
            self.watch.received();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proxy_core::codec::{AsyncReader, AsyncWriter};

    use super::*;

    // A complete IN A query for a.test, and a matching empty answer.
    const QUERY: &[u8] = b"\x00\x18\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

    #[tokio::test(start_paused = true)]
    async fn only_a_complete_matching_dns_message_ends_the_original_wait() {
        for changed in [None, Some(2), Some(15), Some(4)] {
            let watch = Watch::new(Class::Dns, false);
            let mut input = watch.reader(AsyncReader::new(QUERY));
            let mut small = [0; 7];
            while input.read(&mut small).await.unwrap() != 0 {
                watch.uploaded();
            }
            assert!(watch.sent.get().is_some());
            let mut out = watch.writer(AsyncWriter::new(tokio::io::sink()));
            let mut answer = QUERY.to_vec();
            answer[4] |= 0x80;
            if let Some(i) = changed {
                answer[i] ^= if i == 4 { 2 } else { 1 };
            }
            let start = Instant::now();
            out.write_all(&answer[..20]).await.unwrap();
            assert!(watch.first.get().is_none());
            tokio::time::advance(Duration::from_secs(1)).await;
            out.write_all(&answer[20..]).await.unwrap();
            watch.wait().await;
            assert_eq!(watch.first.get().is_some(), changed.is_none());
            assert_eq!(
                start.elapsed(),
                if changed.is_some() {
                    DNS_RESPONSE
                } else {
                    Duration::from_secs(1)
                }
            );
        }
        let mut large = DnsFrame::default();
        assert!(large.push(&[0xff, 0xff]).is_none());
        assert!(large.done && large.bytes.is_empty());
    }
}
