use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Result, ensure};
use reqwest::header;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

pub use mdm_engine::download::HELPER_PIECE as PIECE;
use mdm_engine::limiter::Limiter;
pub const DEADLINE: Duration = Duration::from_secs(45);

#[derive(Serialize, Deserialize)]
pub(crate) struct Job {
    pub url: Url,
    pub start: u64,
    pub end: u64, // exclusive
    pub total: u64,
    pub etag: String,
}

pub fn shareable(url: &Url) -> bool {
    matches!(
        (url.scheme(), url.port_or_known_default()),
        ("https", Some(443)) | ("http", Some(80))
    ) && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && match url.host() {
            Some(url::Host::Domain(h)) => {
                h.contains('.')
                    && !h.ends_with('.')
                    && ![".local", ".lan", ".internal", ".home.arpa", ".localhost"]
                        .iter()
                        .any(|s| h.ends_with(s))
            }
            Some(url::Host::Ipv4(ip)) => public(ip),
            _ => false,
        }
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && matches!(b, 18 | 19))
        && !(a == 192 && (b == 0 && c == 0 || b == 88 && c == 99))
}

impl Job {
    pub fn len(&self) -> Result<usize> {
        ensure!(shareable(&self.url) && self.start < self.end && self.end <= self.total);
        let n = self.end - self.start;
        ensure!(
            n <= PIECE
                && self.etag.len() >= 2
                && self.etag.len() <= 512
                && self.etag.starts_with('"')
                && self.etag.ends_with('"')
                && self.etag[1..self.etag.len() - 1]
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b))
        );
        Ok(n as usize)
    }
}

pub async fn send_job(stream: &mut (impl AsyncWrite + Unpin), job: &Job) -> Result<()> {
    let json = serde_json::to_vec(job)?;
    ensure!(json.len() <= 8192);
    stream.write_u16(json.len() as u16).await?;
    stream.write_all(&json).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_job(stream: &mut (impl AsyncRead + Unpin)) -> Result<Job> {
    let len = stream.read_u16().await?;
    ensure!(len <= 8192);
    let mut data = vec![0; usize::from(len)];
    stream.read_exact(&mut data).await?;
    let job: Job = serde_json::from_slice(&data)?;
    job.len()?;
    Ok(job)
}

pub async fn download(job: Job, limit: std::sync::Arc<Limiter>) -> Result<Vec<u8>> {
    let host = job.url.host_str().unwrap();
    let port = job.url.port_or_known_default().unwrap();
    // Pin this lookup to the connector. Never follow a redirect, use a system proxy, or
    // let a second DNS lookup send a helper to a private service.
    let ips: Vec<_> = tokio::net::lookup_host((host, port))
        .await?
        .filter(|s| matches!(s.ip(), IpAddr::V4(ip) if public(ip)))
        .collect();
    ensure!(!ips.is_empty());
    download_at(&job, &ips, &limit).await
}

pub(super) async fn download_at(job: &Job, ips: &[SocketAddr], limit: &Limiter) -> Result<Vec<u8>> {
    let host = job.url.host_str().unwrap();
    let client = mdm_engine::tls::configure(reqwest::Client::builder())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, ips)
        .connect_timeout(Duration::from_secs(5))
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .build()?;
    let resp = client
        .get(job.url.clone())
        .header(
            header::RANGE,
            format!("bytes={}-{}", job.start, job.end - 1),
        )
        .header(header::IF_RANGE, &job.etag)
        .header(header::ACCEPT_ENCODING, "identity")
        .send()
        .await?;
    ensure!(
        resp.remote_addr()
            .is_some_and(|s| ips.iter().any(|i: &SocketAddr| i.ip() == s.ip()))
    );
    read_range(job, resp, limit).await
}

pub(crate) async fn read_range(
    job: &Job,
    mut resp: reqwest::Response,
    limit: &Limiter,
) -> Result<Vec<u8>> {
    let len = job.len()?;
    ensure!(resp.status() == reqwest::StatusCode::PARTIAL_CONTENT);
    let h = resp.headers();
    ensure!(
        h.get(header::ETAG)
            .is_some_and(|v| v.as_bytes() == job.etag.as_bytes())
    );
    let range = format!("bytes {}-{}/{}", job.start, job.end - 1, job.total);
    ensure!(
        h.get(header::CONTENT_RANGE)
            .is_some_and(|v| v.as_bytes() == range.as_bytes())
    );
    ensure!(
        h.get(header::CONTENT_ENCODING)
            .is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(b"identity"))
    );
    ensure!(resp.content_length().is_none_or(|n| n == len as u64));
    let mut data = Vec::with_capacity(len);
    while let Some(chunk) = resp.chunk().await? {
        ensure!(chunk.len() <= len - data.len());
        limit.acquire(chunk.len() as u64).await;
        data.extend_from_slice(&chunk);
    }
    ensure!(len == data.len());
    Ok(data)
}
