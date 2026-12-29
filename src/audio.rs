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

// One type byte and four protection bytes count even when carried by TLS.
pub(crate) const MAX_AUDIO_PROTO: usize = 1024 - 5;

pub(crate) fn valid_audio(audio: &mumble_udp::Audio, encoded: usize) -> bool {
    encoded <= MAX_AUDIO_PROTO
        && !audio.opus_data.is_empty()
        && matches!(audio.positional_data.len(), 0 | 3)
        && audio.positional_data.iter().all(|v| v.is_finite())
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

    /// Encode the final 20 ms of speech. The next frame starts at zero
    /// with a fresh Opus prediction state, preserving target and bitrate.
    pub fn finish_frame(&mut self, pcm: &[i16]) -> Result<VoicePacket, AudioEncodeError> {
        let mut packet = self.encode_frame(pcm)?;
        packet.is_terminator = true;
        self.encoder.reset_state()?;
        self.reset_sequence();
        Ok(packet)
    }

    fn next_frame_number(&mut self) -> u64 {
        self.next_frame_number_at(Instant::now())
    }

    fn next_frame_number_at(&mut self, now: Instant) -> u64 {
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
                    self.sequence_last = Some(Self::sequence_time(start, self.sequence, now));
                } else {
                    self.sequence = self.sequence.saturating_add(FRAME_TICKS);
                    let start = self.sequence_start.unwrap_or(now);
                    self.sequence_last = Some(Self::sequence_time(start, self.sequence, now));
                }
            }
        }

        self.sequence
    }

    fn sequence_time(start: Instant, sequence: u64, fallback: Instant) -> Instant {
        let offset = Duration::from_millis(sequence.saturating_mul(SEQUENCE_TICK_MS));
        start.checked_add(offset).unwrap_or(fallback)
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
    /// XYZ in the matching positional context, if present.
    pub positional_data: Option<[f32; 3]>,
    /// Server multiplier; PCM is unscaled.
    pub volume_adjustment: Option<f32>,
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
    last_emitted: Option<(u64, u64)>,
    last_accepted_arrival: Option<Instant>,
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
            last_emitted: None,
            last_accepted_arrival: None,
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
        let ready = self
            .queue
            .front()
            .is_some_and(|queued| queued.chunk.target_playback_time <= now);
        ready.then(|| self.pop_next()).flatten()
    }

    /// Pop the next buffered chunk regardless of its target time.
    pub fn pop_front(&mut self) -> Option<SoundChunk> {
        self.pop_next()
    }

    fn pop_next(&mut self) -> Option<SoundChunk> {
        self.queue.pop_front().map(|queued| {
            self.last_emitted = Some((queued.epoch, queued.chunk.frame_number));
            queued.chunk
        })
    }

    /// Decode an inbound voice packet and enqueue it for ordered playout.
    ///
    /// A frame at or below the current epoch's emitted watermark is dropped before decoding.
    /// Buffered lower frames are still reordered until any higher frame is emitted. Frame numbers
    /// do not wrap: `u64::MAX` followed by `0` is late without an explicit boundary.
    ///
    /// A terminator is decoded as normal audio, marks the returned chunk, ends its internal
    /// ordering epoch, and resets the decoder and timing anchors before the next packet. If the
    /// post-terminator decoder reset fails, no queue, epoch, or timing-boundary mutation is
    /// committed. The terminal packet has already been decoded, however, and that decoder state
    /// consumption cannot be rolled back.
    pub fn add(&mut self, packet: &VoicePacket) -> Result<Option<SoundChunk>, AudioDecodeError> {
        self.add_at(packet, Instant::now())
    }

    // This private seam keeps receive-inactivity behavior deterministic in tests. Frame numbers
    // are raw, non-wrapping `u64` values within an epoch: after playout, a packet at or below the
    // emitted watermark is dropped before decoding. Buffered lower frames may still be reordered.
    // A nonterminal packet received at least SEQUENCE_RESET_INTERVAL after the last accepted
    // packet starts a fresh epoch. The decoder reset commits that inactivity boundary before the
    // packet is decoded; if its decode then fails, the old buffered stream remains discarded.
    // Delayed old packets after this boundary are wire-ambiguous because packets carry no epoch.
    fn add_at(
        &mut self,
        packet: &VoicePacket,
        arrival: Instant,
    ) -> Result<Option<SoundChunk>, AudioDecodeError> {
        if !self.receive_sound {
            return Ok(None);
        }

        if !packet.is_terminator && self.receive_inactive(arrival) {
            // Inactivity is authoritative; do not mix a fresh stream with stale buffered audio.
            self.reset_decoder()?;
            self.queue.clear();
            self.advance_stream_epoch();
        }

        if self.already_emitted(packet.frame_number) {
            return Ok(None);
        }

        let epoch = self.receive_epoch;
        let prior_start_sequence = self.start_sequence;
        let prior_start_time = self.start_time;
        let chunk = self.decode_packet_at(packet, arrival)?;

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
        } else {
            self.last_accepted_arrival = Some(arrival);
        }

        Ok(Some(chunk))
    }

    fn decode_packet_at(
        &mut self,
        packet: &VoicePacket,
        arrival: Instant,
    ) -> Result<SoundChunk, AudioDecodeError> {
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
            positional_data: packet.positional_data,
            volume_adjustment: packet.volume_adjustment,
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
                start_time.checked_add(offset).unwrap_or(arrival)
            }
            _ => {
                self.start_sequence = Some(frame_number);
                self.start_time = Some(arrival);
                arrival
            }
        }
    }

    fn receive_inactive(&self, arrival: Instant) -> bool {
        self.last_accepted_arrival
            .and_then(|last| arrival.checked_duration_since(last))
            .is_some_and(|elapsed| elapsed >= SEQUENCE_RESET_INTERVAL)
    }

    fn already_emitted(&self, frame_number: u64) -> bool {
        matches!(
            self.last_emitted,
            Some((epoch, emitted)) if epoch == self.receive_epoch && frame_number <= emitted
        )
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
        // Saturation would require one boundary per u64 value in one queue lifetime.
        self.receive_epoch = self.receive_epoch.saturating_add(1);
        self.start_sequence = None;
        self.start_time = None;
        self.last_emitted = None;
        self.last_accepted_arrival = None;
    }
}

#[cfg(feature = "audio")]
struct Pending {
    packet: VoicePacket,
    arrival: Instant,
    epoch: u64,
}

#[cfg(feature = "audio")]
struct Speaker {
    pending: VecDeque<Pending>,
    decoder: ReceivedAudioQueue,
    epoch: u64,
    emitted: Option<(u64, u64)>,
    anchor: Option<(u64, u64, Instant)>,
    last: Option<Instant>,
    dropped: u64,
}

#[cfg(feature = "audio")]
impl Speaker {
    const DELAY: Duration = Duration::from_millis(60);
    const LIMIT: Duration = Duration::from_millis(200);
    fn new() -> Result<Self, AudioDecodeError> {
        Ok(Self {
            pending: VecDeque::new(),
            decoder: ReceivedAudioQueue::new()?,
            epoch: 0,
            emitted: None,
            anchor: None,
            last: None,
            dropped: 0,
        })
    }

    fn reset(&mut self) {
        self.pending.clear();
        self.decoder.clear();
        self.emitted = None;
        self.anchor = None;
        self.last = None;
        self.epoch = 0;
    }

    fn push(&mut self, p: &VoicePacket, now: Instant) {
        if !self.decoder.receive_sound {
            return;
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= SEQUENCE_RESET_INTERVAL)
        {
            self.reset();
        }
        if self
            .pending
            .iter()
            .any(|q| q.packet.is_terminator && q.packet == *p)
        {
            return;
        }
        let key = (self.epoch, p.frame_number);
        if self.emitted.is_some_and(|old| key <= old) {
            return;
        }
        let idx = self
            .pending
            .partition_point(|q| (q.epoch, q.packet.frame_number) < key);
        if p.is_terminator {
            self.pending.truncate(idx);
        } else if self
            .pending
            .get(idx)
            .is_some_and(|q| (q.epoch, q.packet.frame_number) == key)
        {
            return;
        }
        self.pending.insert(
            idx,
            Pending {
                packet: p.clone(),
                arrival: now,
                epoch: self.epoch,
            },
        );
        if self.pending.len() > 32 {
            self.pending.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.last = Some(now);
        if p.is_terminator {
            self.epoch = self.epoch.saturating_add(1);
        }
    }

    fn drain(&mut self, session: u32, now: Instant, force: bool, out: &mut Vec<(u32, SoundChunk)>) {
        while let Some(q) = self.pending.front() {
            let n = q.packet.frame_number;
            let due = self
                .anchor
                .and_then(|(epoch, first, time)| {
                    if epoch != q.epoch {
                        return None;
                    }
                    time.checked_add(Duration::from_millis(
                        n.saturating_sub(first).saturating_mul(SEQUENCE_TICK_MS),
                    ))
                })
                .filter(|&time| time <= q.arrival + Self::LIMIT && time + Self::DELAY >= q.arrival)
                .unwrap_or(q.arrival + Self::DELAY);
            if !force && due > now {
                break;
            }
            let Some(q) = self.pending.pop_front() else {
                break;
            };
            self.emitted = Some((q.epoch, n));
            if !force && now.saturating_duration_since(q.arrival) > Self::LIMIT {
                self.dropped = self.dropped.saturating_add(1);
                self.anchor = None;
                self.decoder.clear();
                continue;
            }
            // Skip missing sequence slots. Only ordered packets touch Opus state.
            self.anchor = Some((q.epoch, n, due));
            match self.decoder.decode_packet_at(&q.packet, q.arrival) {
                Ok(mut chunk) => {
                    chunk.target_playback_time = due;
                    out.push((session, chunk));
                }
                Err(_) => self.dropped = self.dropped.saturating_add(1),
            }
            if q.packet.is_terminator {
                self.decoder.clear();
                self.anchor = None;
            }
        }
    }
}

/// Shared PCM playout. Per speaker, hold compressed frames for 60 ms before
/// decode, skip missing slots, and discard beyond 32 packets or 200 ms age.
/// Broadcast consumers also observe `RecvError::Lagged` when they fall behind.
#[cfg(feature = "audio")]
#[derive(Default)]
pub struct AudioPlaybackManager {
    queues: Mutex<HashMap<u32, Speaker>>,
}

#[cfg(feature = "audio")]
impl AudioPlaybackManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a packet for ordered decoding; unknown speakers are never synthesized.
    pub async fn ingest(&self, packet: &VoicePacket) -> Result<(), AudioDecodeError> {
        let Some(id @ 1..) = packet.sender_session else {
            return Ok(());
        };
        let mut queues = self.queues.lock().await;
        let speaker = match queues.entry(id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Speaker::new()?),
        };
        speaker.push(packet, Instant::now());
        Ok(())
    }

    async fn drain(&self, now: Instant, force: bool) -> Vec<(u32, SoundChunk)> {
        let mut out = Vec::new();
        for (&session, speaker) in self.queues.lock().await.iter_mut() {
            speaker.drain(session, now, force, &mut out);
        }
        out
    }

    pub async fn drain_ready(&self, now: Instant) -> Vec<(u32, SoundChunk)> {
        self.drain(now, false).await
    }
    pub async fn drain_all(&self) -> Vec<(u32, SoundChunk)> {
        self.drain(Instant::now(), true).await
    }
    /// Number discarded due to age, capacity or decoder errors for this session.
    pub async fn dropped(&self, session: u32) -> u64 {
        self.queues
            .lock()
            .await
            .get(&session)
            .map_or(0, |s| s.dropped)
    }
    pub async fn remove(&self, session: u32) {
        self.queues.lock().await.remove(&session);
    }
    pub async fn clear(&self) {
        self.queues.lock().await.clear();
    }
    pub async fn set_receive_sound(&self, session: u32, enabled: bool) {
        let mut queues = self.queues.lock().await;
        if let Entry::Vacant(e) = queues.entry(session) {
            let Ok(speaker) = Speaker::new() else { return };
            e.insert(speaker);
        }
        if let Some(s) = queues.get_mut(&session) {
            if s.decoder.receive_sound != enabled {
                s.reset();
                s.decoder.set_receive_sound(enabled);
            }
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
    fn terminal_restart() {
        let mut encoder = AudioEncoder::new(0).unwrap();
        let pcm = vec![2345; encoder.frame_size()];
        let first = encoder.encode_frame(&pcm).unwrap();
        assert!(encoder.finish_frame(&pcm[1..]).is_err());
        let end = encoder.finish_frame(&pcm).unwrap();
        assert!(end.is_terminator && !end.opus_data.is_empty());
        assert_eq!(end.frame_number, 2);
        assert_eq!(encoder.encode_frame(&pcm).unwrap(), first);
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
    fn encoder_frame_numbers_saturate_at_u64_max() {
        let mut encoder = AudioEncoder::new(0).expect("encoder");
        let start = Instant::now();
        encoder.sequence = u64::MAX - FRAME_TICKS;
        encoder.sequence_start = Some(start);
        encoder.sequence_last = Some(start);

        assert_eq!(encoder.next_frame_number_at(start), u64::MAX);
        assert_eq!(
            encoder.next_frame_number_at(start + Duration::from_millis(AUDIO_FRAME_MS as u64)),
            u64::MAX
        );
        assert_eq!(
            encoder.next_frame_number_at(start + Duration::from_millis(2 * AUDIO_FRAME_MS as u64)),
            u64::MAX
        );
    }

    #[test]
    fn received_queue_drops_late_and_duplicate_frames_after_emission() {
        let [lower, higher, _third] = encode_three_packets();
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();

        queue.add_at(&higher, arrival).expect("higher");
        assert_eq!(
            queue.pop_front().expect("higher queued").frame_number,
            higher.frame_number
        );
        assert_eq!(queue.last_emitted, Some((0, higher.frame_number)));
        assert_eq!(queue.last_accepted_arrival, Some(arrival));

        assert!(queue.add_at(&lower, arrival).expect("late").is_none());
        assert!(queue.add_at(&higher, arrival).expect("duplicate").is_none());
        assert!(queue.is_empty());
        assert_eq!(queue.last_accepted_arrival, Some(arrival));
    }

    #[test]
    fn received_queue_pop_ready_updates_emitted_watermark() {
        let packet = encode_fresh_packet(0);
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();
        let chunk = queue
            .add_at(&packet, arrival)
            .expect("packet")
            .expect("chunk");

        assert_eq!(
            queue
                .pop_ready(chunk.target_playback_time)
                .expect("ready chunk")
                .frame_number,
            packet.frame_number
        );
        assert!(queue.add_at(&packet, arrival).expect("duplicate").is_none());
        assert!(queue.is_empty());
    }

    #[test]
    fn received_queue_terminator_resets_emitted_watermark() {
        let [first, mut terminal, _third] = encode_three_packets();
        terminal.is_terminator = true;
        let fresh = encode_fresh_packet(700);
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();

        queue.add_at(&first, arrival).expect("first");
        queue.pop_front().expect("first queued");
        queue.add_at(&terminal, arrival).expect("terminal");
        assert_eq!(queue.last_emitted, None);
        assert_eq!(queue.last_accepted_arrival, None);

        assert_eq!(
            queue
                .add_at(&fresh, arrival)
                .expect("fresh")
                .expect("fresh chunk")
                .frame_number,
            0
        );
    }

    #[test]
    fn received_queue_inactivity_starts_fresh_epoch_and_discards_stale_chunks() {
        let [first, _second, stale] = encode_three_packets();
        let fresh = encode_fresh_packet(700);
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();
        let fresh_arrival = arrival + SEQUENCE_RESET_INTERVAL;

        queue.add_at(&first, arrival).expect("first");
        queue.add_at(&stale, arrival).expect("stale");
        let fresh_chunk = queue
            .add_at(&fresh, fresh_arrival)
            .expect("fresh")
            .expect("fresh chunk");

        assert_eq!(fresh_chunk.target_playback_time, fresh_arrival);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.pop_front().expect("fresh queued").frame_number, 0);
    }

    #[test]
    fn received_queue_below_inactivity_threshold_keeps_late_frame_dropped() {
        let [lower, higher, _third] = encode_three_packets();
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();
        let before_reset = arrival + SEQUENCE_RESET_INTERVAL - Duration::from_nanos(1);

        queue.add_at(&higher, arrival).expect("higher");
        queue.pop_front().expect("higher queued");
        assert!(queue.add_at(&lower, before_reset).expect("late").is_none());
        assert_eq!(queue.receive_epoch, 0);
        assert!(queue.is_empty());
    }

    #[test]
    fn received_queue_clear_and_receive_toggle_reset_emitted_watermark() {
        let [_lower, higher, _third] = encode_three_packets();
        let fresh = encode_fresh_packet(700);
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();

        queue.add_at(&higher, arrival).expect("higher");
        queue.pop_front().expect("higher queued");
        queue.clear();
        assert_eq!(queue.last_emitted, None);
        assert_eq!(queue.last_accepted_arrival, None);
        assert!(queue
            .add_at(&fresh, arrival)
            .expect("fresh after clear")
            .is_some());

        queue.clear();
        queue.add_at(&higher, arrival).expect("higher again");
        queue.pop_front().expect("higher queued");
        queue.set_receive_sound(false);
        queue.set_receive_sound(true);
        assert_eq!(queue.last_emitted, None);
        assert_eq!(queue.last_accepted_arrival, None);
        assert!(queue
            .add_at(&fresh, arrival)
            .expect("fresh after toggle")
            .is_some());
    }

    #[test]
    fn received_queue_treats_u64_max_as_non_wrapping() {
        let [mut near_max, _middle, mut max] = encode_three_packets();
        near_max.frame_number = u64::MAX - 2;
        max.frame_number = u64::MAX;
        let mut zero = encode_fresh_packet(700);
        zero.frame_number = 0;
        let mut queue = ReceivedAudioQueue::new().expect("queue");
        let arrival = Instant::now();

        queue.add_at(&near_max, arrival).expect("near max");
        queue
            .add_at(&max, arrival + Duration::from_millis(AUDIO_FRAME_MS as u64))
            .expect("max");
        assert_eq!(
            drain_frame_numbers(&mut queue),
            vec![u64::MAX - 2, u64::MAX]
        );
        assert!(queue.add_at(&zero, arrival).expect("zero late").is_none());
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

#[cfg(all(test, feature = "audio"))]
#[test]
fn playout_is_bounded_even_at_sequence_saturation() {
    let mut speaker = Speaker::new().unwrap();
    let now = Instant::now();
    let mut enc = AudioEncoder::new(0).unwrap();
    let mut p = enc.encode_frame(&[500; 960]).unwrap();
    for i in 0..50 {
        p.frame_number = i;
        speaker.push(&p, now);
    }
    assert_eq!(speaker.pending.len(), 32);
    assert_eq!(speaker.dropped, 18);
    let mut out = Vec::new();
    speaker.drain(1, now + Duration::from_secs(1), false, &mut out);
    assert!(out.is_empty());
    assert_eq!(speaker.dropped, 50);
    p.frame_number = u64::MAX;
    speaker.push(&p, now);
    speaker.drain(1, now + Speaker::LIMIT, false, &mut out);
    assert_eq!(out.len(), 1);
    p.frame_number = 0;
    speaker.push(&p, now + Duration::from_secs(4));
    assert!(speaker.pending.is_empty());
    speaker.push(&p, now + SEQUENCE_RESET_INTERVAL);
    speaker.drain(
        1,
        now + SEQUENCE_RESET_INTERVAL + Speaker::DELAY,
        false,
        &mut out,
    );
    assert_eq!(out[1].1.frame_number, 0);
}
