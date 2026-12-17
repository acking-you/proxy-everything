//! Static codec dispatch after route selection; no plaintext native policy.
use std::borrow::Cow;

use proxy_core::codec::{AsyncNormalCodec, AsyncReader, AsyncWriter};
use proxy_core::secure_transport::ProxyStream;
use proxy_core::{
    MyAsyncReadExt, MyAsyncWriteExt, get_decryptor_codec, get_encryptor_codec, start_proxy_observed,
};
use proxy_usage::Meter;
use snafu::ResultExt;
use tokio::io::{ReadHalf, WriteHalf};

use super::{Forwarder, ProxySnafu, Result, get_uri};

pub type TcpAsyncReader<T = ReadHalf<ProxyStream>> = AsyncReader<T>;
pub type HttpClientReader =
    TcpAsyncReader<tokio::io::Chain<std::io::Cursor<Vec<u8>>, ReadHalf<ProxyStream>>>;
pub type TcpAsyncWriter<T = WriteHalf<ProxyStream>> = AsyncWriter<T>;

pub struct ForwardContext {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) need_proxy: bool,
    pub(super) observation: Option<proxy_routing::access::ObservationGuard>,
    pub(super) session: Option<proxy_routing::access::UpstreamSession>,
    pub(super) http_request: bool,
    pub(super) meter: Option<Meter>,
    pub(super) msg_key: Option<Cow<'static, str>>,
}

pub struct TcpForwardImpl<R = TcpAsyncReader> {
    pub(super) context: ForwardContext,
    pub(super) client_reader: R,
    pub(super) client_writer: TcpAsyncWriter,
    pub(super) server_reader: TcpAsyncReader,
    pub(super) server_writer: TcpAsyncWriter,
}

// ============================================================================
// Common Helper Functions
// ============================================================================

/// Splits a TcpStream into async reader and writer.
///
/// This is a convenience function that wraps the stream splitting
/// and adapter creation into a single call.
#[inline]
pub fn split_and_wrap(stream: impl Into<ProxyStream>) -> (TcpAsyncReader, TcpAsyncWriter) {
    let (r, w) = stream.into().into_split();
    (AsyncReader::new(r), AsyncWriter::new(w))
}

impl<R: MyAsyncReadExt + Send + Unpin> Forwarder for TcpForwardImpl<R> {
    #[tracing::instrument(skip_all, fields(
        host = %self.context.host,
        port = self.context.port,
        proxied = self.context.need_proxy,
    ))]
    async fn forward(self) -> Result<()> {
        let TcpForwardImpl {
            context,
            client_reader,
            client_writer,
            server_reader,
            server_writer,
        } = self;
        let ForwardContext {
            need_proxy,
            host,
            port,
            msg_key,
            observation,
            session: _session,
            http_request,
            meter,
        } = context;

        tracing::debug!(
            host,
            port,
            need_proxy,
            legacy_payload_codec = msg_key.is_some()
        );

        // A missing legacy codec means a direct/external or already-v3 stream.
        let transfer = Transfer {
            host: &host,
            msg_key,
            server_reader,
            server_writer,
            meter,
        };
        let result = if let Some(guard) = observation {
            let watch = super::progress::Watch::new(guard.class(), http_request);
            if http_request && transfer.msg_key.is_none() {
                watch.uploaded();
            }
            let copy = transfer.run(
                watch.reader(client_reader),
                watch.writer(client_writer),
                || watch.uploaded(),
            );
            tokio::pin!(copy);
            watch.forward(guard, copy).await
        } else {
            transfer.run(client_reader, client_writer, || {}).await
        };
        result.with_context(|_| ProxySnafu {
            uri: get_uri(&host, port),
        })
    }
}

struct Transfer<'a> {
    host: &'a str,
    msg_key: Option<Cow<'static, str>>,
    server_reader: TcpAsyncReader,
    server_writer: TcpAsyncWriter,
    meter: Option<Meter>,
}

impl Transfer<'_> {
    async fn run(
        self,
        client_reader: impl MyAsyncReadExt + Send + Unpin,
        client_writer: impl MyAsyncWriteExt + Send + Unpin,
        mut observe: impl FnMut() + Send,
    ) -> proxy_core::Result<()> {
        let mut account = progress::<true>(self.meter.clone());
        let uploaded = |bytes| {
            observe();
            account(bytes);
        };
        let downloaded = progress::<false>(self.meter);
        match self.msg_key {
            Some(key) => {
                start_proxy_observed(
                    self.host,
                    get_encryptor_codec(&key, client_reader)?,
                    get_decryptor_codec(&key, self.server_reader)?,
                    client_writer,
                    self.server_writer,
                    uploaded,
                    downloaded,
                )
                .await
            }
            None => {
                start_proxy_observed(
                    self.host,
                    AsyncNormalCodec::new(client_reader),
                    AsyncNormalCodec::new(self.server_reader),
                    client_writer,
                    self.server_writer,
                    uploaded,
                    downloaded,
                )
                .await
            }
        }
    }
}

fn progress<const UPLOAD: bool>(mut meter: Option<Meter>) -> impl FnMut(u64) {
    let mut previous = 0;
    move |total| {
        if let Some(meter) = &mut meter {
            let delta = total - previous;
            previous = total;
            if UPLOAD {
                meter.record(delta, 0);
            } else {
                meter.record(0, delta);
            }
        }
    }
}
