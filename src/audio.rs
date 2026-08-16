//! Helpers for working with UDP audio packets.
//!
//! The Mumble UDP protocol wraps Opus frames inside the `MumbleUDP.Audio`
//! protobuf message.  This module provides a light-weight Rust wrapper that
//! keeps the wire representation at arm's length while giving higher level code
//! a more idiomatic API.

use crate::proto::mumble_udp;

#[cfg(feature = "audio")]
use crate::proto::mumble::CodecVersion;
#[cfg(feature = "audio")]
use opus::{Application, Bitrate, Channels, Decoder as OpusDecoder, Encoder as OpusEncoder};
#[cfg(feature = "audio")]
use std::collections::{hash_map::Entry, HashMap, VecDeque};
#[cfg(feature = "audio")]
use std::time::{Duration, Instant};
#[cfg(feature = "audio")]
use thiserror::Error;
#[cfg(feature = "audio")]
use tokio::sync::Mutex;

/// Identifies how the recipient should interpret the audio payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioHeader {
    /// Client originated audio targeting a specific voice target.
    Target(u32),
    /// Server originated audio describing the transmission context.
    Context(u32),
}

impl From<AudioHeader> for mumble_udp::audio::Header {
    fn from(value: AudioHeader) -> Self {
        match value {
            AudioHeader::Target(id) => mumble_udp::audio::Header::Target(id),
            AudioHeader::Context(ctx) => mumble_udp::audio::Header::Context(ctx),
        }
    }
}

impl From<mumble_udp::audio::Header> for AudioHeader {
    fn from(value: mumble_udp::audio::Header) -> Self {
        match value {
            mumble_udp::audio::Header::Target(id) => AudioHeader::Target(id),
            mumble_udp::audio::Header::Context(ctx) => AudioHeader::Context(ctx),
        }
    }
}

/// Encapsulated Opus frame ready for UDP transport.
#[derive(Debug, Clone, PartialEq)]
pub struct VoicePacket {
    /// Header instruction describing the routing semantics.
    pub header: AudioHeader,
    /// Session identifier of the sending client, if known.
    pub sender_session: Option<u32>,
    /// Monotonically increasing frame number within the audio stream.
    pub frame_number: u64,
    /// Raw Opus-encoded audio payload.
    pub opus_data: Vec<u8>,
    /// Optional XYZ positional coordinates.
    pub positional_data: Option<[f32; 3]>,
    /// Optional volume multiplier provided by the server.
    pub volume_adjustment: Option<f32>,
    /// True if this packet terminates the stream.
    pub is_terminator: bool,
}

impl VoicePacket {
    /// Serialise the packet into the protobuf structure used on the wire.
    pub fn into_proto(self) -> mumble_udp::Audio {
        let positional = self.positional_data.map(Vec::from).unwrap_or_default();
        mumble_udp::Audio {
            header: Some(self.header.into()),
            sender_session: self.sender_session.unwrap_or_default(),
            frame_number: self.frame_number,
            opus_data: self.opus_data,
            positional_data: positional,
            volume_adjustment: self.volume_adjustment.unwrap_or_default(),
            is_terminator: self.is_terminator,
        }
    }

    /// Construct a packet from the protobuf representation delivered by the server.
    pub fn from_proto(proto: &mumble_udp::Audio) -> Option<Self> {
        let header = proto.header.as_ref().copied()?.into();
        let positional_data = if proto.positional_data.len() == 3 {
            Some([
                proto.positional_data[0],
                proto.positional_data[1],
                proto.positional_data[2],
            ])
        } else {
            None
        };
        let volume_adjustment = if proto.volume_adjustment == 0.0 {
            None
        } else {
            Some(proto.volume_adjustment)
        };
        Some(Self {
            header,
            sender_session: if proto.sender_session == 0 {
                None
            } else {
                Some(proto.sender_session)
            },
            frame_number: proto.frame_number,
            opus_data: proto.opus_data.clone(),
            positional_data,
            volume_adjustment,
            is_terminator: proto.is_terminator,
        })
    }
}

#[cfg(feature = "audio")]
const SAMPLE_RATE: u32 = 48_000;
#[cfg(feature = "audio")]
const DEFAULT_CHANNELS: Channels = Channels::Mono;
#[cfg(feature = "audio")]
const AUDIO_FRAME_MS: u32 = 20;
#[cfg(feature = "audio")]
const FRAME_SIZE_MONO: usize = (SAMPLE_RATE as usize * AUDIO_FRAME_MS as usize) / 1000;
#[cfg(feature = "audio")]
const SEQUENCE_TICK_MS: u64 = 10;
#[cfg(feature = "audio")]
const SEQUENCE_RESET_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(feature = "audio")]
const FRAME_DURATION_DOUBLE: Duration = Duration::from_millis((AUDIO_FRAME_MS as u64) * 2);
#[cfg(feature = "audio")]
const FRAME_TICKS: u64 = (AUDIO_FRAME_MS as u64) / SEQUENCE_TICK_MS;
#[cfg(feature = "audio")]
const MAX_COMPRESSED_SIZE: usize = 4 * 1024;
#[cfg(feature = "audio")]
const UDP_OVERHEAD_BYTES_PER_PACKET: u32 = 35;
#[cfg(feature = "audio")]
const UDP_OVERHEAD_BITS_PER_PACKET: u32 = UDP_OVERHEAD_BYTES_PER_PACKET * 8;
#[cfg(feature = "audio")]
const PACKETS_PER_SECOND: u32 = 1000 / AUDIO_FRAME_MS;
#[cfg(feature = "audio")]
const UDP_OVERHEAD_BITS_PER_SECOND: u32 = UDP_OVERHEAD_BITS_PER_PACKET * PACKETS_PER_SECOND;
#[cfg(feature = "audio")]
const MIN_AUDIO_BITRATE: u32 = 6_000;
#[cfg(feature = "audio")]
const MAX_DECODE_SAMPLES: usize = (SAMPLE_RATE as usize / 1000) * 120;

/// Stateful Opus encoder that mirrors pymumble's default audio settings.
#[cfg(feature = "audio")]
pub struct AudioEncoder {
    encoder: OpusEncoder,
    frame_size: usize,
    target: u32,
    positional_data: Option<[f32; 3]>,
    volume_adjustment: Option<f32>,
    sequence: u64,
    sequence_start: Option<Instant>,
    sequence_last: Option<Instant>,
    bandwidth_limit: Option<u32>,
}

#[cfg(feature = "audio")]
impl AudioEncoder {
    /// Create a VOIP-mode Opus encoder with mono output and 20 ms frames.
    pub fn new(target: u32) -> Result<Self, AudioEncodeError> {
        Self::with_codec(target, None)
    }

    /// Construct an encoder that honours the negotiated codec settings.
    pub fn with_codec(target: u32, codec: Option<&CodecVersion>) -> Result<Self, AudioEncodeError> {
        if let Some(codec) = codec {
            if !codec.opus.unwrap_or_default() {
                return Err(AudioEncodeError::UnsupportedCodec);
            }
        }
        let mut encoder = OpusEncoder::new(SAMPLE_RATE, DEFAULT_CHANNELS, Application::Voip)?;
        encoder.set_bitrate(Bitrate::Auto)?;
        Ok(Self {
            encoder,
            frame_size: FRAME_SIZE_MONO,
            target,
            positional_data: None,
            volume_adjustment: None,
            sequence: 0,
            sequence_start: None,
            sequence_last: None,
            bandwidth_limit: None,
        })
    }

    /// Return the number of PCM samples (per channel) expected for each frame.
    pub fn frame_size(&self) -> usize {
        self.frame_size
    }

    /// Override the VoiceTarget identifier attached to each packet.
    pub fn set_target(&mut self, target: u32) {
        self.target = target;
    }

    /// Attach positional coordinates (XYZ metres) to subsequent packets.
    pub fn set_positional(&mut self, coords: Option<[f32; 3]>) {
        self.positional_data = coords;
    }

    /// Configure the server-provided volume multiplier propagated to listeners.
    pub fn set_volume_adjustment(&mut self, volume: Option<f32>) {
        self.volume_adjustment = volume;
    }

    /// Reset the running frame counter (useful when starting a fresh stream).
    pub fn reset_sequence(&mut self) {
        self.sequence = 0;
        self.sequence_start = None;
        self.sequence_last = None;
    }

    /// Apply the negotiated bandwidth limit and adjust the encoder bitrate.
    ///
    /// The server's `max_bandwidth` value is expressed in bits per second. We subtract
    /// protocol overhead approximated from pymumble to derive the Opus target bitrate.
    pub fn set_bandwidth_limit(
        &mut self,
        total_bits_per_second: Option<u32>,
    ) -> Result<(), AudioEncodeError> {
        self.bandwidth_limit = total_bits_per_second;
        match total_bits_per_second {
            Some(total) => {
                let effective = total
                    .saturating_sub(UDP_OVERHEAD_BITS_PER_SECOND)
                    .max(MIN_AUDIO_BITRATE)
                    .min(i32::MAX as u32) as i32;
                self.encoder.set_bitrate(Bitrate::Bits(effective))?;
            }
            None => {
                self.encoder.set_bitrate(Bitrate::Auto)?;
            }
        }
        Ok(())
    }

    /// Encode a PCM frame (16-bit little endian) into a [`VoicePacket`].
    ///
    /// The input slice must contain exactly 960 samples (20 ms at 48 kHz mono),
    /// matching pymumble's defaults.
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<VoicePacket, AudioEncodeError> {
        if pcm.len() != self.frame_size {
            return Err(AudioEncodeError::InvalidFrameSize {
                expected: self.frame_size,
                actual: pcm.len(),
            });
        }

        let mut buffer = vec![0u8; MAX_COMPRESSED_SIZE];
        let encoded_bytes = self.encoder.encode(pcm, &mut buffer)?;
        buffer.truncate(encoded_bytes);

        let frame_number = self.next_frame_number();

        let packet = VoicePacket {
            header: AudioHeader::Target(self.target),
            sender_session: None,
            frame_number,
            opus_data: buffer,
            positional_data: self.positional_data,
            volume_adjustment: self.volume_adjustment,
            is_terminator: false,
        };

        Ok(packet)
    }

    fn next_frame_number(&mut self) -> u64 {
        let now = Instant::now();

        match self.sequence_last {
            None => {
                self.sequence = 0;
                self.sequence_start = Some(now);
                self.sequence_last = Some(now);
            }
            Some(last) => {
                if now.duration_since(last) >= SEQUENCE_RESET_INTERVAL {
                    self.sequence = 0;
                    self.sequence_start = Some(now);
                    self.sequence_last = Some(now);
                } else if now.duration_since(last) >= FRAME_DURATION_DOUBLE {
                    let start = self.sequence_start.unwrap_or(now);
                    let elapsed = now.duration_since(start);
                    let ticks = (elapsed.as_millis() / SEQUENCE_TICK_MS as u128) as u64;
                    self.sequence = ticks;
                    let theoretical =
                        start + Duration::from_millis(self.sequence * SEQUENCE_TICK_MS);
                    self.sequence_last = Some(theoretical);
                } else {
                    self.sequence = self.sequence.saturating_add(FRAME_TICKS);
                    let start = self.sequence_start.unwrap_or(now);
                    let theoretical =
                        start + Duration::from_millis(self.sequence * SEQUENCE_TICK_MS);
                    self.sequence_last = Some(theoretical);
                }
            }
        }

        self.sequence
    }
}

/// Errors that can occur while encoding PCM frames into Opus packets.
#[cfg(feature = "audio")]
#[derive(Debug, Error)]
pub enum AudioEncodeError {
    /// Input slice did not match the expected frame size.
    #[error("invalid frame size: expected {expected} samples, got {actual}")]
    InvalidFrameSize { expected: usize, actual: usize },
    /// Selected codec is not currently supported by the encoder.
    #[error("codec negotiation requested unsupported encoder")]
    UnsupportedCodec,
    /// Underlying Opus encoder failure.
    #[error(transparent)]
    Opus(#[from] opus::Error),
}

/// Errors that can occur while decoding Opus packets from the network.
#[cfg(feature = "audio")]
#[derive(Debug, Error)]
pub enum AudioDecodeError {
    /// Unsupported or invalid codec payload encountered.
    #[error("unsupported audio codec")]
    UnsupportedCodec,
    /// Underlying Opus decoder failure.
    #[error(transparent)]
    Opus(#[from] opus::Error),
}

/// Decoded audio frame coupled with scheduling metadata for jitter buffering.
#[cfg(feature = "audio")]
#[derive(Clone, Debug)]
pub struct SoundChunk {
    /// Raw PCM data decoded to 16-bit mono.
    pub pcm: Vec<i16>,
    /// Monotonic frame number as supplied by the sender.
    pub frame_number: u64,
    /// Voice routing header.
    pub header: AudioHeader,
    /// Session identifier of the sender, when provided.
    pub sender_session: Option<u32>,
    /// Timestamp when this chunk arrived locally.
    pub arrival_time: Instant,
    /// Scheduled playout time derived from the frame sequence numbers.
    pub target_playback_time: Instant,
    /// Duration of the PCM slice.
    pub duration: Duration,
    /// True when this valid PCM chunk explicitly terminates its audio stream.
    ///
    /// This compatibility-visible field is preserved from [`VoicePacket`] so callers can
    /// observe the boundary after decoding. A terminal chunk is emitted normally and once.
    pub is_terminator: bool,
}

#[cfg(feature = "audio")]
struct QueuedChunk {
    epoch: u64,
    chunk: SoundChunk,
}

/// Jitter-buffer queue that mirrors pymumble's receive-side ordering logic.
#[cfg(feature = "audio")]
pub struct ReceivedAudioQueue {
    decoder: OpusDecoder,
    queue: VecDeque<QueuedChunk>,
    start_sequence: Option<u64>,
    start_time: Option<Instant>,
    receive_epoch: u64,
    receive_sound: bool,
}

#[cfg(feature = "audio")]
impl ReceivedAudioQueue {
    /// Create a new queue configured for 48 kHz mono Opus streams.
    pub fn new() -> Result<Self, AudioDecodeError> {
        let decoder = OpusDecoder::new(SAMPLE_RATE, Channels::Mono)?;
        Ok(Self {
            decoder,
            queue: VecDeque::new(),
            start_sequence: None,
            start_time: None,
            receive_epoch: 0,
            receive_sound: true,
        })
    }

    /// Enable or disable buffering of received audio.
    ///
    /// Disabling drops buffered chunks and resets decoder and timing state. A transition from
    /// disabled to enabled performs the same reset before fresh packets are accepted.
    pub fn set_receive_sound(&mut self, value: bool) {
        if !value || self.receive_sound != value {
            self.clear();
        }
        self.receive_sound = value;
    }

    /// Return the number of buffered chunks waiting to be played.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// True when no chunks are buffered.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Drop all buffered audio and reset decoding and timing for a fresh stream.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.advance_stream_epoch();
        if let Err(error) = self.reset_decoder() {
            tracing::warn!(%error, "failed to reset opus decoder state after clearing audio");
        }
    }

    /// Access the next chunk scheduled for playout without removing it.
    pub fn front(&self) -> Option<&SoundChunk> {
        self.queue.front().map(|queued| &queued.chunk)
    }

    /// Pop the next chunk scheduled for playout if its target time has arrived.
    pub fn pop_ready(&mut self, now: Instant) -> Option<SoundChunk> {
        if let Some(queued) = self.queue.front() {
            if queued.chunk.target_playback_time <= now {
                return self.queue.pop_front().map(|queued| queued.chunk);
            }
        }
        None
    }

    /// Pop the next buffered chunk regardless of its target time.
    pub fn pop_front(&mut self) -> Option<SoundChunk> {
        self.queue.pop_front().map(|queued| queued.chunk)
    }

    /// Decode an inbound voice packet and enqueue it for ordered playout.
    ///
    /// Returns the decoded chunk for immediate inspection. A terminator is decoded as normal
    /// audio, marks the returned chunk, ends its internal ordering epoch, and resets the decoder
    /// and timing anchors before the next packet.
    ///
    /// If the post-terminator decoder reset fails, no queue, epoch, or timing-boundary mutation is
    /// committed. The terminal packet has already been decoded, however, and that decoder state
    /// consumption cannot be rolled back.
    pub fn add(&mut self, packet: &VoicePacket) -> Result<Option<SoundChunk>, AudioDecodeError> {
        if !self.receive_sound {
            return Ok(None);
        }

        let epoch = self.receive_epoch;
        let prior_start_sequence = self.start_sequence;
        let prior_start_time = self.start_time;
        let chunk = self.decode_packet(packet)?;

        if chunk.is_terminator {
            if let Err(error) = self.reset_decoder() {
                // Decoding may have selected a new arrival anchor; the failed boundary must not.
                self.start_sequence = prior_start_sequence;
                self.start_time = prior_start_time;
                return Err(error);
            }
            self.queue.retain(|queued| {
                queued.epoch != epoch || queued.chunk.frame_number < chunk.frame_number
            });
        }
        self.enqueue(epoch, chunk.clone());

        if chunk.is_terminator {
            self.advance_stream_epoch();
        }

        Ok(Some(chunk))
    }

    fn decode_packet(&mut self, packet: &VoicePacket) -> Result<SoundChunk, AudioDecodeError> {
        let arrival = Instant::now();

        let mut buffer = vec![0i16; MAX_DECODE_SAMPLES];
        let samples = self.decoder.decode(&packet.opus_data, &mut buffer, false)?;
        buffer.truncate(samples);

        let duration = if samples == 0 {
            Duration::from_millis(0)
        } else {
            Duration::from_secs_f64(samples as f64 / SAMPLE_RATE as f64)
        };

        let target_playback_time = self.compute_target_time(packet.frame_number, arrival);

        Ok(SoundChunk {
            pcm: buffer,
            frame_number: packet.frame_number,
            header: packet.header,
            sender_session: packet.sender_session,
            arrival_time: arrival,
            target_playback_time,
            duration,
            is_terminator: packet.is_terminator,
        })
    }

    fn compute_target_time(&mut self, frame_number: u64, arrival: Instant) -> Instant {
        match (self.start_sequence, self.start_time) {
            (Some(start_seq), Some(start_time)) if frame_number > start_seq => {
                let ticks = frame_number.saturating_sub(start_seq);
                let offset = Duration::from_millis(ticks.saturating_mul(SEQUENCE_TICK_MS));
                start_time + offset
            }
            _ => {
                self.start_sequence = Some(frame_number);
                self.start_time = Some(arrival);
                arrival
            }
        }
    }

    fn enqueue(&mut self, epoch: u64, chunk: SoundChunk) {
        let position = self.queue.iter().position(|existing| {
            existing.epoch > epoch
                || (existing.epoch == epoch && existing.chunk.frame_number > chunk.frame_number)
        });
        let queued = QueuedChunk { epoch, chunk };
        match position {
            Some(index) => self.queue.insert(index, queued),
            None => self.queue.push_back(queued),
        }
    }

    fn reset_decoder(&mut self) -> Result<(), AudioDecodeError> {
        self.decoder.reset_state()?;
        Ok(())
    }

    fn advance_stream_epoch(&mut self) {
        // Saturation would require one terminal boundary per u64 value in one queue lifetime.
        self.receive_epoch = self.receive_epoch.saturating_add(1);
        self.start_sequence = None;
        self.start_time = None;
    }
}

/// Shared jitter buffer manager coordinating playback per remote session.
#[cfg(feature = "audio")]
#[derive(Default)]
pub struct AudioPlaybackManager {
    queues: Mutex<HashMap<u32, ReceivedAudioQueue>>,
}

#[cfg(feature = "audio")]
impl AudioPlaybackManager {
    /// Construct a new playback manager.
    pub fn new() -> Self {
        Self {
            queues: Mutex::new(HashMap::new()),
        }
    }

    /// Decode and enqueue an inbound voice packet for the associated session.
    pub async fn ingest(&self, packet: &VoicePacket) -> Result<(), AudioDecodeError> {
        let session = packet.sender_session.unwrap_or(0);
        let mut guard = self.queues.lock().await;
        let queue = match guard.entry(session) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(ReceivedAudioQueue::new()?),
        };
        queue.add(packet)?;
        Ok(())
    }

    /// Retrieve all chunks whose scheduled playout time has elapsed.
    pub async fn drain_ready(&self, now: Instant) -> Vec<(u32, SoundChunk)> {
        let mut guard = self.queues.lock().await;
        let mut ready = Vec::new();
        for (&session, queue) in guard.iter_mut() {
            while let Some(chunk) = queue.pop_ready(now) {
                ready.push((session, chunk));
            }
        }
        ready
    }

    /// Flush all buffered audio, irrespective of target time.
    pub async fn drain_all(&self) -> Vec<(u32, SoundChunk)> {
        let mut guard = self.queues.lock().await;
        let mut ready = Vec::new();
        for (&session, queue) in guard.iter_mut() {
            while let Some(chunk) = queue.pop_front() {
                ready.push((session, chunk));
            }
        }
        ready
    }

    /// Toggle whether audio should be buffered for a specific session.
    ///
    /// Disabling and a disabled-to-enabled transition drop buffered chunks and reset decoder and
    /// timing state before any fresh audio is accepted.
    pub async fn set_receive_sound(&self, session: u32, enabled: bool) {
        let mut guard = self.queues.lock().await;
        match guard.entry(session) {
            Entry::Occupied(mut entry) => entry.get_mut().set_receive_sound(enabled),
            Entry::Vacant(entry) => match ReceivedAudioQueue::new() {
                Ok(mut queue) => {
                    queue.set_receive_sound(enabled);
                    entry.insert(queue);
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        session,
                        enabled,
                        "failed to create audio receive queue while toggling reception"
                    );
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packet() -> VoicePacket {
        VoicePacket {
            header: AudioHeader::Target(1),
            sender_session: Some(42),
            frame_number: 123,
            opus_data: vec![1, 2, 3, 4],
            positional_data: Some([0.0, 1.0, 2.0]),
            volume_adjustment: Some(0.75),
            is_terminator: false,
        }
    }

    #[test]
    fn roundtrip_voice_packet() {
        let mut packet = sample_packet();
        packet.is_terminator = true;
        let proto = packet.clone().into_proto();
        assert!(proto.is_terminator);
        let decoded = VoicePacket::from_proto(&proto).expect("header");
        assert_eq!(packet, decoded);
        assert!(decoded.is_terminator);
    }

    #[test]
    fn missing_positional_data_is_optional() {
        let mut proto = sample_packet().into_proto();
        proto.positional_data.clear();
        let decoded = VoicePacket::from_proto(&proto).expect("header");
        assert_eq!(decoded.positional_data, None);
    }

    #[test]
    fn zero_volume_is_treated_as_none() {
        let mut proto = sample_packet().into_proto();
        proto.volume_adjustment = 0.0;
        let decoded = VoicePacket::from_proto(&proto).expect("header");
        assert_eq!(decoded.volume_adjustment, None);
    }

    #[test]
    fn sender_session_roundtrips_via_zero() {
        let mut proto = sample_packet().into_proto();
        proto.sender_session = 0;
        let decoded = VoicePacket::from_proto(&proto).expect("header");
        assert_eq!(decoded.sender_session, None);
    }
}

#[cfg(all(test, feature = "audio"))]
mod audio_feature_tests {
    use super::*;

    fn encode_packets(count: usize, sample: i16) -> Vec<VoicePacket> {
        let mut encoder = AudioEncoder::new(0).expect("encoder");
        let frame = vec![sample; encoder.frame_size()];
        (0..count)
            .map(|_| encoder.encode_frame(&frame).expect("encode"))
            .collect()
    }

    fn encode_three_packets() -> [VoicePacket; 3] {
        encode_packets(3, 0).try_into().expect("three packets")
    }

    fn encode_fresh_packet(sample: i16) -> VoicePacket {
        encode_packets(1, sample).pop().expect("fresh packet")
    }

    fn drain_frame_numbers(queue: &mut ReceivedAudioQueue) -> Vec<u64> {
        std::iter::from_fn(|| queue.pop_front().map(|chunk| chunk.frame_number)).collect()
    }

    #[test]
    fn encoder_produces_voice_packet() {
        let mut encoder = AudioEncoder::new(0).expect("encoder");
        let frame = vec![0i16; encoder.frame_size()];
        let packet = encoder.encode_frame(&frame).expect("encode");
        assert_eq!(packet.frame_number, 0);
        assert_eq!(packet.header, AudioHeader::Target(0));
        assert!(!packet.opus_data.is_empty());
    }

    #[test]
    fn received_queue_orders_scrambled_frames() {
        let [first, second, third] = encode_three_packets();
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        queue.add(&third).expect("third");
        queue.add(&first).expect("first");
        queue.add(&second).expect("second");

        assert_eq!(
            drain_frame_numbers(&mut queue),
            vec![first.frame_number, second.frame_number, third.frame_number]
        );
    }

    #[test]
    fn received_queue_retains_duplicate_frames_in_arrival_order() {
        let [first, second, third] = encode_three_packets();
        let mut duplicate = second.clone();
        duplicate.header = AudioHeader::Target(1);
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        for packet in [&third, &first, &second, &duplicate] {
            queue.add(packet).expect("packet");
        }

        let chunks: Vec<_> = std::iter::from_fn(|| queue.pop_front()).collect();
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.frame_number)
                .collect::<Vec<_>>(),
            vec![
                first.frame_number,
                second.frame_number,
                duplicate.frame_number,
                third.frame_number
            ]
        );
        assert_eq!(chunks[1].header, second.header);
        assert_eq!(chunks[2].header, duplicate.header);
    }

    #[test]
    fn received_queue_emits_only_received_frames_across_gap() {
        let [first, _second, third] = encode_three_packets();
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        queue.add(&third).expect("third");
        queue.add(&first).expect("first");

        assert_eq!(
            drain_frame_numbers(&mut queue),
            vec![first.frame_number, third.frame_number]
        );
    }

    #[test]
    fn received_queue_emits_normal_and_terminal_chunks_marked_in_order() {
        let [first, mut terminal, _future] = encode_three_packets();
        terminal.is_terminator = true;
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        queue.add(&first).expect("first");
        let decoded_terminal = queue.add(&terminal).expect("terminal").expect("chunk");

        assert!(decoded_terminal.is_terminator);
        let chunks: Vec<_> = std::iter::from_fn(|| queue.pop_front()).collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].frame_number, first.frame_number);
        assert!(!chunks[0].is_terminator);
        assert_eq!(chunks[1].frame_number, terminal.frame_number);
        assert!(chunks[1].is_terminator);
    }

    #[test]
    fn received_queue_terminal_prunes_equal_and_higher_buffered_frames() {
        let packets = encode_packets(4, 0);
        let mut terminal = packets[1].clone();
        terminal.is_terminator = true;
        let mut equal = terminal.clone();
        equal.is_terminator = false;
        equal.header = AudioHeader::Target(1);
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        for packet in [&packets[0], &equal, &packets[2], &packets[3], &terminal] {
            queue.add(packet).expect("packet");
        }

        let chunks: Vec<_> = std::iter::from_fn(|| queue.pop_front()).collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].frame_number, packets[0].frame_number);
        assert_eq!(chunks[1].frame_number, terminal.frame_number);
        assert!(chunks[1].is_terminator);
    }

    #[test]
    fn received_queue_orders_fresh_frame_zero_after_buffered_terminal() {
        let [first, mut terminal, _future] = encode_three_packets();
        terminal.is_terminator = true;
        let fresh = encode_fresh_packet(700);
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        queue.add(&first).expect("first");
        queue.add(&terminal).expect("terminal");
        let fresh_chunk = queue.add(&fresh).expect("fresh").expect("chunk");

        assert_eq!(fresh_chunk.frame_number, 0);
        assert!(fresh_chunk.target_playback_time >= fresh_chunk.arrival_time);
        let chunks: Vec<_> = std::iter::from_fn(|| queue.pop_front()).collect();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].frame_number, first.frame_number);
        assert!(chunks[1].is_terminator);
        assert_eq!(chunks[2].frame_number, fresh.frame_number);
        assert!(!chunks[2].is_terminator);
    }

    #[test]
    fn received_queue_starts_fresh_after_terminal_is_drained() {
        let [first, mut terminal, _third] = encode_three_packets();
        terminal.is_terminator = true;
        let mut fresh = encode_fresh_packet(700);
        fresh.frame_number = 100;
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        queue.add(&first).expect("first");
        queue.add(&terminal).expect("terminal");
        assert!(!queue.pop_front().expect("first chunk").is_terminator);
        assert!(queue.pop_front().expect("terminal chunk").is_terminator);

        let fresh_chunk = queue.add(&fresh).expect("fresh").expect("chunk");
        assert_eq!(fresh_chunk.frame_number, fresh.frame_number);
        assert_eq!(fresh_chunk.target_playback_time, fresh_chunk.arrival_time);
        assert_eq!(fresh_chunk.pcm.len(), FRAME_SIZE_MONO);
        assert_eq!(
            queue.pop_front().expect("fresh queued").frame_number,
            fresh.frame_number
        );
    }

    #[test]
    fn received_queue_clear_resets_timing_and_decoder() {
        let [first, _second, third] = encode_three_packets();
        let mut fresh = encode_fresh_packet(700);
        fresh.frame_number = 100;
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        let before_clear = queue.add(&first).expect("first").expect("chunk");
        let future = queue.add(&third).expect("third").expect("chunk");
        assert!(future.target_playback_time > before_clear.arrival_time);
        queue.clear();
        assert!(queue.is_empty());

        let fresh_chunk = queue.add(&fresh).expect("fresh").expect("chunk");
        assert_eq!(fresh_chunk.target_playback_time, fresh_chunk.arrival_time);
        assert_eq!(fresh_chunk.pcm.len(), FRAME_SIZE_MONO);
        assert_ne!(fresh_chunk.pcm, before_clear.pcm);
    }

    #[test]
    fn received_queue_disable_and_reenable_resets_and_drops_packets() {
        let [first, _second, third] = encode_three_packets();
        let mut fresh = encode_fresh_packet(700);
        fresh.frame_number = 100;
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        let before_disable = queue.add(&first).expect("first").expect("chunk");
        queue.add(&third).expect("third");
        queue.set_receive_sound(false);
        assert!(queue.is_empty());
        assert!(queue.add(&fresh).expect("disabled add").is_none());

        queue.set_receive_sound(true);
        let fresh_chunk = queue.add(&fresh).expect("fresh").expect("chunk");
        assert_eq!(fresh_chunk.target_playback_time, fresh_chunk.arrival_time);
        assert_eq!(fresh_chunk.pcm.len(), FRAME_SIZE_MONO);
        assert_ne!(fresh_chunk.pcm, before_disable.pcm);
    }

    #[test]
    fn received_queue_pop_ready_does_not_emit_future_terminal_early() {
        let [_first, mut terminal, _future] = encode_three_packets();
        terminal.is_terminator = true;
        let mut queue = ReceivedAudioQueue::new().expect("queue");

        let terminal_chunk = queue.add(&terminal).expect("terminal").expect("chunk");
        let before_target = terminal_chunk
            .target_playback_time
            .checked_sub(Duration::from_nanos(1))
            .expect("target after instant origin");
        assert!(queue.pop_ready(before_target).is_none());
        assert!(
            queue
                .pop_ready(terminal_chunk.target_playback_time)
                .expect("terminal ready")
                .is_terminator
        );
    }

    #[tokio::test]
    async fn playback_manager_disable_before_first_ingest_drops_audio() {
        let manager = AudioPlaybackManager::new();
        let mut packet = encode_fresh_packet(0);
        packet.sender_session = Some(42);

        manager.set_receive_sound(42, false).await;
        manager
            .ingest(&packet)
            .await
            .expect("ingest while disabled");
        assert!(manager.drain_all().await.is_empty());

        manager.set_receive_sound(42, true).await;
        manager.ingest(&packet).await.expect("ingest after enable");
        let chunks = manager.drain_all().await;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0, 42);
        assert_eq!(chunks[0].1.frame_number, packet.frame_number);
    }
}
