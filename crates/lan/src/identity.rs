use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
pub const CHUNK: usize = 32 * 1024;
const TAG: usize = 16;

#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub public: [u8; 32],
    private: [u8; 32],
    pub legacy: Option<String>,
}

pub fn fingerprint(public: &[u8]) -> String {
    hex::encode(Sha256::digest(public))
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("device.json");
        match std::fs::read(&path) {
            Ok(data) => return Ok(serde_json::from_slice(&data)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        // Keep previous explicit blocks when both computers upgrade from v1.
        #[derive(Deserialize)]
        struct OldIdentity {
            cert: Vec<u8>,
        }
        let legacy = match std::fs::read(dir.join("identity.json")) {
            Ok(bytes) => Some(fingerprint(
                &serde_json::from_slice::<OldIdentity>(&bytes)?.cert,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let keys = Builder::new(PATTERN.parse()?).generate_keypair()?;
        let identity = Self {
            public: keys.public.as_slice().try_into()?,
            private: keys.private.as_slice().try_into()?,
            legacy,
        };
        std::fs::create_dir_all(dir)?;
        mdm_ipc::private_write(&path, &serde_json::to_vec(&identity)?)?;
        Ok(identity)
    }

    pub fn handshake(&self, peer: Option<&[u8]>) -> Result<HandshakeState> {
        let builder = Builder::new(PATTERN.parse()?).local_private_key(&self.private)?;
        Ok(match peer {
            Some(key) => builder.remote_public_key(key)?.build_initiator()?,
            None => builder.build_responder()?,
        })
    }
}

async fn read_frame(stream: &mut TcpStream, max: usize) -> Result<Vec<u8>> {
    let n = usize::from(stream.read_u16().await?);
    ensure!(n >= TAG && n <= max);
    let mut data = vec![0; n];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

async fn write_frame(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    stream.write_u16(data.len().try_into()?).await?;
    stream.write_all(data).await?;
    Ok(())
}

pub struct Channel {
    pub socket: TcpStream,
    state: TransportState,
}

impl Channel {
    pub async fn open(
        mut socket: TcpStream,
        mut hs: HandshakeState,
        allowed: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Self> {
        socket.set_nodelay(true)?;
        let mut reply = [0u8; 128];
        if hs.is_initiator() {
            let n = hs.write_message(&[], &mut reply)?;
            write_frame(&mut socket, &reply[..n]).await?;
        }
        let frame = read_frame(&mut socket, reply.len()).await?;
        ensure!(hs.read_message(&frame, &mut reply)? == 0);
        ensure!(allowed(
            hs.get_remote_static().context("missing device key")?
        ));
        if !hs.is_initiator() {
            let n = hs.write_message(&[], &mut reply)?;
            write_frame(&mut socket, &reply[..n]).await?;
        }
        Ok(Self {
            socket,
            state: hs.into_transport_mode()?,
        })
    }

    pub async fn send(&mut self, message: &[u8]) -> Result<()> {
        ensure!(message.len() <= CHUNK);
        let mut frame = vec![0; message.len() + TAG];
        let n = self.state.write_message(message, &mut frame)?;
        write_frame(&mut self.socket, &frame[..n]).await
    }

    pub async fn receive(&mut self, max: usize) -> Result<Vec<u8>> {
        ensure!(max <= CHUNK);
        let frame = read_frame(&mut self.socket, max + TAG).await?;
        let mut data = vec![0; frame.len() - TAG];
        let n = self.state.read_message(&frame, &mut data)?;
        data.truncate(n);
        Ok(data)
    }

    pub fn peer(&self) -> &[u8] {
        self.state
            .get_remote_static()
            .expect("IK authenticates both static keys")
    }
}
