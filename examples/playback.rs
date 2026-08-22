use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use hound::WavReader;
use mumblers::{AudioEncoder, ClientType, ConnectionConfig, MumbleConnection};
use tokio::time::{interval, MissedTickBehavior};

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    /// Target host to connect to.
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    host: String,
    /// Path to a 48 kHz mono 16-bit PCM WAV file.
    #[arg(short = 'f', long)]
    file: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Local self-signed servers require this explicit development-only opt-in.
    let mut config = ConnectionConfig::builder(&args.host)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .username("recorder")
        .build();
    if let Ok(username) = std::env::var("MUMBLE_USERNAME") {
        config.username = username;
    }
    if let Ok(password) = std::env::var("MUMBLE_PASSWORD") {
        config.password = Some(password);
    }
    config.client_type = ClientType::Regular;

    let mut connection = MumbleConnection::new(config);
    connection.connect().await?;

    println!("Connected. Waiting for UDP CryptSetup…");
    connection
        .wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await?;
    println!("UDP tunnel negotiated, starting playback.");

    let negotiated_codec = connection.codec_version().await;
    if let Some(codec) = &negotiated_codec {
        println!("Codec preferences: {:?}", codec);
    }

    let mut reader = WavReader::open(&args.file)?;
    let spec = reader.spec();
    if spec.sample_rate != 48_000 {
        return Err("example requires 48 kHz audio".into());
    }
    if spec.channels != 1 {
        return Err("example currently supports mono audio only".into());
    }
    if spec.bits_per_sample != 16 {
        return Err("example requires 16-bit PCM WAV input".into());
    }

    let mut encoder = AudioEncoder::with_codec(0, negotiated_codec.as_ref())?;
    let state = connection.state().await;
    encoder
        .set_bandwidth_limit(state.max_bandwidth)
        .map_err(|err| -> Box<dyn std::error::Error> { Box::new(err) })?;
    let frame_size = encoder.frame_size();
    let mut frame = Vec::with_capacity(frame_size);
    let mut ticker = interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Burst);

    for sample in reader.samples::<i16>() {
        frame.push(sample?);
        if frame.len() == frame_size {
            ticker.tick().await;
            send_frame(&connection, &mut encoder, &frame).await?;
            frame.clear();
        }
    }

    if !frame.is_empty() {
        frame.resize(frame_size, 0);
        ticker.tick().await;
        send_frame(&connection, &mut encoder, &frame).await?;
    }

    println!("Playback finished.");
    Ok(())
}

async fn send_frame(
    connection: &MumbleConnection,
    encoder: &mut AudioEncoder,
    samples: &[i16],
) -> Result<(), Box<dyn std::error::Error>> {
    let packet = encoder.encode_frame(samples)?;
    connection.send_audio(packet).await?;
    Ok(())
}
