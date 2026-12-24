use std::future::Future;
use std::io;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http_body::{Body, Frame, SizeHint};
use hyper::body::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

// Credit is measured in bit-nanoseconds, so even rates that aren't whole bytes/s are exact.
const BYTE: u128 = 8_000_000_000;
const BURST_NS: u128 = 10_000_000;
const REFILL_NS: u128 = 5_000_000;
const MAX_CHUNK: usize = 64 * 1024;
type Timer = Option<Pin<Box<Sleep>>>;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Direction {
    Upload,
    Download,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RateSpec {
    pub(crate) total: Option<NonZeroU64>,
    pub(crate) upload: Option<NonZeroU64>,
    pub(crate) download: Option<NonZeroU64>,
}

impl std::fmt::Display for RateSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut separator = "";
        for (name, rate) in [
            ("total", self.total),
            ("upload", self.upload),
            ("download", self.download),
        ] {
            if let Some(rate) = rate {
                write!(f, "{separator}{name}={rate}")?;
                separator = ", ";
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct RateLimit {
    spec: RateSpec,
    buckets: Mutex<Buckets>,
}

#[derive(Debug)]
struct Buckets {
    total: Option<Bucket>,
    upload: Option<Bucket>,
    download: Option<Bucket>,
}

#[derive(Debug)]
struct Bucket {
    bps: u128,
    credit: u128,
    last_refill: Instant,
}

impl Bucket {
    fn new(bps: NonZeroU64, now: Instant) -> Self {
        let bps = u128::from(bps.get());
        Self {
            bps,
            credit: (bps * BURST_NS).max(BYTE),
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let cap = (self.bps * BURST_NS).max(BYTE);
        let elapsed = now
            .duration_since(self.last_refill)
            .as_nanos()
            .min(BURST_NS.max(BYTE.div_ceil(self.bps)));
        self.credit = (self.credit + elapsed * self.bps).min(cap);
        self.last_refill = now;
    }

    fn refill_wait(&self, target: u128) -> Duration {
        Duration::from_nanos((target - self.credit).div_ceil(self.bps) as u64)
    }
}

impl RateLimit {
    pub(crate) fn new(spec: RateSpec) -> Self {
        let now = Instant::now();
        let bucket = |bps| Bucket::new(bps, now);
        Self {
            spec,
            buckets: Mutex::new(Buckets {
                total: spec.total.map(bucket),
                upload: spec.upload.map(bucket),
                download: spec.download.map(bucket),
            }),
        }
    }

    pub(crate) fn spec(&self) -> RateSpec {
        self.spec
    }

    pub(crate) fn applies(&self, direction: Direction) -> bool {
        self.spec.total.is_some()
            || match direction {
                Direction::Upload => self.spec.upload.is_some(),
                Direction::Download => self.spec.download.is_some(),
            }
    }

    fn poll_transfer(
        &self, direction: Direction, cx: &mut Context<'_>, timer: &mut Timer, len: usize, batch_write: bool,
        transfer: impl FnOnce(&mut Context<'_>, usize) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if len == 0 {
            return transfer(cx, 0);
        }
        let mut buckets = self
            .buckets
            .lock()
            .map_err(|_| io::Error::other("traffic rate limiter lock poisoned"))?;
        let now = Instant::now();
        let Buckets {
            total,
            upload,
            download,
        } = &mut *buckets;
        let directional = match direction {
            Direction::Upload => upload,
            Direction::Download => download,
        };
        let mut active = [total.as_mut(), directional.as_mut()];
        let mut allowed = len.min(MAX_CHUNK) as u128;
        // Writing a single newly refilled byte can turn into a separate TLS record.
        // Wait for a refill quantum of the slowest active bucket, or the whole short write.
        let min_credit = if batch_write {
            let min_bps = active.iter().flatten().map(|bucket| bucket.bps).min().unwrap_or(0);
            allowed.min((min_bps * REFILL_NS / BYTE).max(1)) * BYTE
        } else {
            BYTE
        };
        let mut wait = Duration::ZERO;
        for bucket in active.iter_mut().flatten() {
            bucket.refill(now);
            allowed = allowed.min(bucket.credit / BYTE);
            if bucket.credit < min_credit {
                let target = if batch_write {
                    min_credit
                } else {
                    (bucket.bps * REFILL_NS).max(BYTE)
                };
                wait = wait.max(bucket.refill_wait(target));
            }
        }
        if wait.is_zero() {
            // Check and debit both budgets atomically. Only actual nonblocking I/O consumes credit.
            let transferred = ready!(transfer(cx, allowed as usize))?;
            for bucket in active.into_iter().flatten() {
                bucket.credit -= transferred as u128 * BYTE;
            }
            return Poll::Ready(Ok(transferred));
        }

        drop(buckets);
        let deadline = now + wait;
        let sleep = timer.get_or_insert_with(|| Box::pin(sleep_until(deadline)));
        if sleep.deadline() != deadline {
            sleep.as_mut().reset(deadline);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

#[derive(Clone, Default)]
pub(crate) struct SocketUserLimit(Arc<std::sync::OnceLock<Arc<RateLimit>>>);

impl SocketUserLimit {
    pub(crate) fn bind_first(&self, limit: Arc<RateLimit>) {
        self.0.get_or_init(|| limit);
    }

    pub(crate) fn has_total(&self) -> bool {
        self.0.get().is_some_and(|limit| limit.spec().total.is_some())
    }
}

enum IoLimit {
    Fixed(Option<Arc<RateLimit>>),
    SocketUser(SocketUserLimit),
}

impl IoLimit {
    fn for_direction(&self, direction: Direction) -> Option<&RateLimit> {
        match self {
            Self::Fixed(limit) => limit.as_deref(),
            Self::SocketUser(limit) => limit.0.get().map(Arc::as_ref),
        }
        .filter(|limit| limit.applies(direction))
    }
}

pub(crate) struct ShapedIo<T> {
    inner: T,
    limit: IoLimit,
    read_timer: Timer,
    write_timer: Timer,
}

impl<T> ShapedIo<T> {
    pub(crate) fn new(inner: T, limit: Option<Arc<RateLimit>>) -> Self {
        Self::with_limit(inner, IoLimit::Fixed(limit))
    }

    pub(crate) fn with_socket_user_limit(inner: T, limit: Option<SocketUserLimit>) -> Self {
        Self::with_limit(inner, limit.map_or(IoLimit::Fixed(None), IoLimit::SocketUser))
    }

    fn with_limit(inner: T, limit: IoLimit) -> Self {
        Self {
            inner,
            limit,
            read_timer: None,
            write_timer: None,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ShapedIo<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(limit) = this.limit.for_direction(Direction::Upload) else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };
        limit
            .poll_transfer(Direction::Upload, cx, &mut this.read_timer, buf.remaining(), false, |cx, allowed| {
                let mut window = ReadBuf::new(buf.initialize_unfilled_to(allowed));
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut window))?;
                let read = window.filled().len();
                buf.advance(read);
                Poll::Ready(Ok(read))
            })
            .map_ok(|_| ())
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ShapedIo<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(limit) = this.limit.for_direction(Direction::Download) else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        limit.poll_transfer(Direction::Download, cx, &mut this.write_timer, buf.len(), true, |cx, allowed| {
            Pin::new(&mut this.inner).poll_write(cx, &buf[..allowed])
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.limit.for_direction(Direction::Download).is_none() && self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.limit.for_direction(Direction::Download).is_none() {
            Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
        } else {
            self.poll_write(cx, bufs.iter().find(|buf| !buf.is_empty()).map_or(&[], |buf| &**buf))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) struct ShapedBody<B> {
    inner: B,
    limit: Option<Arc<RateLimit>>,
    direction: Direction,
    pending: Bytes,
    timer: Timer,
}

impl<B> std::fmt::Debug for ShapedBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShapedBody")
            .field("limited", &self.limit.is_some())
            .finish_non_exhaustive()
    }
}

impl<B> ShapedBody<B> {
    pub(crate) fn new(inner: B, limit: Option<Arc<RateLimit>>, direction: Direction) -> Self {
        Self {
            inner,
            limit: limit.filter(|limit| limit.applies(direction)),
            direction,
            pending: Bytes::new(),
            timer: None,
        }
    }
}

impl<B> Body for ShapedBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        let Some(limit) = &this.limit else {
            return Pin::new(&mut this.inner)
                .poll_frame(cx)
                .map(|frame| frame.map(|result| result.map_err(io::Error::other)));
        };
        if this.pending.is_empty() {
            let frame = match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(err)) => return Poll::Ready(Some(Err(io::Error::other(err)))),
                None => return Poll::Ready(None),
            };
            match frame.into_data() {
                Ok(bytes) if !bytes.is_empty() => this.pending = bytes,
                Ok(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                Err(trailers) => return Poll::Ready(Some(Ok(trailers))),
            }
        }
        let len = ready!(limit.poll_transfer(
            this.direction,
            cx,
            &mut this.timer,
            this.pending.len(),
            matches!(this.direction, Direction::Download) || limit.spec.total.is_some(),
            |_, allowed| { Poll::Ready(Ok(allowed)) }
        ))?;
        Poll::Ready(Some(Ok(Frame::data(this.pending.split_to(len)))))
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let pending = self.pending.len() as u64;
        let inner = self.inner.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(pending));
        if let Some(upper) = inner.upper().and_then(|upper| upper.checked_add(pending)) {
            hint.set_upper(upper);
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::poll;
    use http_body_util::{BodyExt, Full};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn upload_and_download_on_different_connections_share_the_burst() {
        let limit = Arc::new(RateLimit::new(RateSpec {
            total: NonZeroU64::new(20_000_000),
            ..RateSpec::default()
        }));
        let (upload, mut sender) = duplex(32_000);
        let (download, mut receiver) = duplex(32_000);
        let mut upload = ShapedIo::new(upload, Some(limit.clone()));
        let mut download = ShapedIo::new(download, Some(limit));
        // A pending read must not consume credit.
        let mut data = vec![0; 30_000];
        assert!(poll!(std::pin::pin!(upload.read(&mut data))).is_pending());
        sender.write_all(&vec![7; 30_000]).await.unwrap();
        assert_eq!(upload.read(&mut data).await.unwrap(), 25_000);
        assert!(data[..25_000].iter().all(|&byte| byte == 7));
        let payload = vec![9; 30_000];
        let mut write = std::pin::pin!(download.write(&payload));
        assert!(poll!(&mut write).is_pending());
        assert!(poll!(std::pin::pin!(receiver.read(&mut data))).is_pending());
        tokio::time::advance(Duration::from_millis(5)).await;
        assert_eq!(write.await.unwrap(), 12_500);
        assert_eq!(receiver.read(&mut data).await.unwrap(), 12_500);
        assert!(data[..12_500].iter().all(|&byte| byte == 9));
    }

    #[tokio::test(start_paused = true)]
    async fn pending_failed_and_short_io_only_debit_bytes_actually_transferred() {
        let limit = RateLimit::new(RateSpec {
            total: NonZeroU64::new(8_000),
            upload: NonZeroU64::new(8_000),
            download: NonZeroU64::new(8_000),
        });
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut timer = None;
        assert!(
            limit
                .poll_transfer(Direction::Upload, &mut cx, &mut timer, 100, false, |_, allowed| {
                    assert_eq!(allowed, 10);
                    Poll::Pending
                })
                .is_pending()
        );
        assert!(matches!(
            limit.poll_transfer(Direction::Upload, &mut cx, &mut timer, 100, false, |_, allowed| {
                assert_eq!(allowed, 10);
                Poll::Ready(Err(io::Error::other("test I/O failed")))
            }),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            limit.poll_transfer(Direction::Upload, &mut cx, &mut timer, 100, false, |_, allowed| {
                assert_eq!(allowed, 10);
                Poll::Ready(Ok(3))
            }),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(
            limit.poll_transfer(Direction::Download, &mut cx, &mut timer, 100, true, |_, allowed| {
                assert_eq!(allowed, 7, "the shared total must only debit the three bytes actually read");
                Poll::Ready(Ok(allowed))
            }),
            Poll::Ready(Ok(7))
        ));
        assert!(
            limit
                .poll_transfer(Direction::Upload, &mut cx, &mut timer, 100, false, |_, _| {
                    panic!("the two successful transfers already spent the entire shared burst")
                })
                .is_pending()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn download_writes_batch_refilled_credit_without_holding_small_writes() {
        let limit = Arc::new(RateLimit::new(RateSpec {
            total: NonZeroU64::new(8_000_000),
            download: NonZeroU64::new(20_000_000),
            ..RateSpec::default()
        }));
        let (inner, mut client) = duplex(16_000);
        let mut io = ShapedIo::new(inner, Some(limit));
        let payload = vec![7; 16_000];
        let mut received = vec![0; 16_000];
        assert_eq!(io.write(&payload).await.unwrap(), 10_000);
        assert_eq!(client.read(&mut received).await.unwrap(), 10_000);

        let mut write = std::pin::pin!(io.write(&payload));
        tokio::time::advance(Duration::from_micros(1)).await;
        assert!(poll!(&mut write).is_pending(), "refilling one byte must not trigger a new write");
        assert!(poll!(std::pin::pin!(client.read(&mut received))).is_pending());
        tokio::time::advance(Duration::from_micros(4_999)).await;
        assert_eq!(write.await.unwrap(), 5_000, "batch must fit the slower shared bucket");
        assert_eq!(client.read(&mut received).await.unwrap(), 5_000);

        tokio::time::advance(Duration::from_micros(3)).await;
        assert!(matches!(poll!(std::pin::pin!(io.write(b"end"))), Poll::Ready(Ok(3))));
        assert_eq!(client.read(&mut received).await.unwrap(), 3);
        assert_eq!(&received[..3], b"end");
    }

    #[tokio::test(start_paused = true)]
    async fn direction_buckets_are_independent() {
        let limit = Arc::new(RateLimit::new(RateSpec {
            upload: NonZeroU64::new(8_000),
            download: NonZeroU64::new(16_000),
            ..RateSpec::default()
        }));
        let (inner, mut client) = duplex(64);
        let mut io = ShapedIo::new(inner, Some(limit));
        let payload = [7; 32];
        client.write_all(&payload).await.unwrap();
        let mut buf = [0; 32];
        assert_eq!(io.read(&mut buf).await.unwrap(), 10);
        assert!(poll!(std::pin::pin!(io.read(&mut buf))).is_pending());
        assert_eq!(io.write(&payload).await.unwrap(), 20);
        assert!(poll!(std::pin::pin!(io.write(&payload))).is_pending());
        assert_eq!(client.read(&mut buf).await.unwrap(), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn upload_uses_both_its_own_bucket_and_the_shared_total() {
        let limit = Arc::new(RateLimit::new(RateSpec {
            total: NonZeroU64::new(8_000),
            upload: NonZeroU64::new(1_600),
            download: None,
        }));
        let (inner, mut client) = duplex(64);
        let mut io = ShapedIo::new(inner, Some(limit));
        let payload = [7; 32];
        client.write_all(&payload).await.unwrap();
        let mut buf = [0; 32];
        assert_eq!(io.read(&mut buf).await.unwrap(), 2, "upload has a smaller budget than total");
        assert!(poll!(std::pin::pin!(io.read(&mut buf))).is_pending());
        assert_eq!(io.write(&payload).await.unwrap(), 8, "upload also spent 2 bytes of the shared budget");
        assert!(poll!(std::pin::pin!(io.write(&payload))).is_pending());
        tokio::time::advance(Duration::from_millis(10)).await;
        assert_eq!(io.write(&payload).await.unwrap(), 10);
        // Upload has replenished its own budget, but can't pass when the total bucket is empty.
        assert!(poll!(std::pin::pin!(io.read(&mut buf))).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn body_downloads_and_shared_uploads_batch_credit_without_holding_small_tail() {
        for (direction, spec) in [
            (
                Direction::Download,
                RateSpec {
                    download: NonZeroU64::new(8_000),
                    ..RateSpec::default()
                },
            ),
            (
                Direction::Upload,
                RateSpec {
                    total: NonZeroU64::new(8_000),
                    ..RateSpec::default()
                },
            ),
        ] {
            let limit = Arc::new(RateLimit::new(spec));
            let inner = Full::new(Bytes::from_static(b"0123456789abcdeXYZ"));
            let mut body = ShapedBody::new(inner, Some(limit), direction);
            assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "0123456789");

            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(poll!(std::pin::pin!(body.frame())).is_pending(), "one byte must not trigger a body frame");
            tokio::time::advance(Duration::from_millis(4)).await;
            let Poll::Ready(Some(Ok(frame))) = poll!(std::pin::pin!(body.frame())) else {
                panic!("a full refill quantum should be ready");
            };
            assert_eq!(frame.into_data().unwrap(), "abcde");

            tokio::time::advance(Duration::from_millis(3)).await;
            let Poll::Ready(Some(Ok(frame))) = poll!(std::pin::pin!(body.frame())) else {
                panic!("a short tail should not wait for a full refill quantum");
            };
            assert_eq!(frame.into_data().unwrap(), "XYZ");
            assert!(body.is_end_stream());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shapes_large_body_frames_without_losing_length_or_trailers() {
        let limit = Arc::new(RateLimit::new(RateSpec {
            total: NonZeroU64::new(8_000),
            ..RateSpec::default()
        }));
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", "ok".parse().unwrap());
        let headers = trailers.clone();
        let inner = Full::new(Bytes::from_static(b"0123456789abcdefghijkl")).with_trailers(async { Some(Ok(headers)) });
        let mut body = ShapedBody::new(Box::pin(inner), Some(limit), Direction::Download);
        assert_eq!(body.size_hint().exact(), Some(22));
        assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "0123456789");
        assert_eq!(body.size_hint().exact(), Some(12));
        assert!(!body.is_end_stream());
        let rest = body.collect().await.unwrap();
        assert_eq!(rest.trailers(), Some(&trailers));
        assert_eq!(rest.to_bytes(), "abcdefghijkl");
    }
}
