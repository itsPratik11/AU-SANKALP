import React, { useEffect, useRef, useState } from 'react';
import {
  Phone,
  PhoneOff,
  Mic,
  MicOff,
  Send,
  ShieldCheck,
  Clock,
  BookOpen,
  Users,
  AlertTriangle,
  FileText,
  Home,
  PanelRightOpen,
  PanelRightClose,
  Sparkles,
  CheckCircle2,
} from 'lucide-react';

const WS_URL = 'ws://localhost:8000/ws/call';
const API_BASE = 'http://localhost:8000';

const GUARD_STEPS = [
  'UNVERIFIED',
  'ASK_MOBILE',
  'OFFER_NEW_ACCOUNT',
  'ASK_CIF',
  'ASK_OTP',
  'SECONDARY_AUTH',
  'AUTHENTICATED',
  'AWAITING_CONFIRMATION',
  'COMMITTED',
];

function detectLanguage(text) {
  if (/[\u0A80-\u0AFF]/.test(text)) return 'Gujarati';
  const hasDevanagari = /[\u0900-\u097F]/.test(text);
  const marathiWords = /(माझे|माझ्या|मला|खाते|कार्ड|ब्लॉक|करा|किती|आहे|शिल्लक|ठेव|व्याज)/;
  const hinglishWords = /\b(haan|nahi|mera|khata|paisa|batao|karo|bhai|ji|sawa|lakh|kya|hai)\b/i;
  if (hasDevanagari) {
    return marathiWords.test(text) ? 'Marathi' : 'Hindi';
  }
  if (hinglishWords.test(text)) return 'Hinglish';
  return 'English';
}

function nowTime() {
  return new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export default function App() {
  const [callActive, setCallActive] = useState(false);
  const [isRecording, setIsRecording] = useState(false);
  const [isMuted, setIsMuted] = useState(false);
  const [micLevel, setMicLevel] = useState(0);
  const [micError, setMicError] = useState('');
  const [liveInterimText, setLiveInterimText] = useState('');
  const [inputText, setInputText] = useState('');
  const [inlineInput, setInlineInput] = useState('');
  const [language, setLanguage] = useState('English');
  const [transcripts, setTranscripts] = useState([]);

  const [guardState, setGuardState] = useState('UNVERIFIED');
  const [guardPayload, setGuardPayload] = useState({
    cif_id: null,
    pending_action: null,
    pending_tx_action: null,
    last_error: null,
    proactive_advisory_hints: [],
  });
  const [latencyMs, setLatencyMs] = useState(null);
  const [turnLatency, setTurnLatency] = useState(null);
  const [reportSummary, setReportSummary] = useState(null);
  const [activeSessionId, setActiveSessionId] = useState(null);

  const [showInspector, setShowInspector] = useState(false);
  const [inspectorTab, setInspectorTab] = useState('security');
  const [customers, setCustomers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [handoffTicket, setHandoffTicket] = useState(null);
  const [callEndedStatus, setCallEndedStatus] = useState(null);

  const wsRef = useRef(null);
  const sendTimeRef = useRef(null);
  const audioRef = useRef(null);
  const playbackCtxRef = useRef(null);
  const playbackSourceRef = useRef(null);
  const isTtsPlayingRef = useRef(false);
  const ttsCooldownUntilRef = useRef(0);
  const recorderStartTimeRef = useRef(0);
  const utteranceRef = useRef(null);
  const mediaRecorderRef = useRef(null);
  const mediaStreamRef = useRef(null);
  const audioChunksRef = useRef([]);
  const audioCtxRef = useRef(null);
  const rafRef = useRef(null);
  const callActiveRef = useRef(false);
  const isMutedRef = useRef(false);
  const speechActiveRef = useRef(false);
  const speechStartTimeRef = useRef(0);
  const lastSpeechTimeRef = useRef(0);
  const bargeInFramesRef = useRef(0);
  const bargeInStartTimeRef = useRef(0);
  const ttsQueueTokenRef = useRef(0);
  const audioClipQueueRef = useRef([]);
  const isDrainingQueueRef = useRef(false);
  const streamingClipsExpectedRef = useRef(false);
  const guardStateRef = useRef('UNVERIFIED');
  const discardNextUtteranceRef = useRef(false);
  const recognitionRef = useRef(null);
  const recognitionResultOffsetRef = useRef(0);
  const sessionTokenRef = useRef(null);
  const sessionIdRef = useRef(null);
  const heartbeatRef = useRef(null);
  const inactivityTimerRef = useRef(null);
  const inactivityStageRef = useRef(0);
  const pendingCallEndRef = useRef(false);
  const pendingCallEndReasonRef = useRef('call_ended');
  const pendingCallEndTimerRef = useRef(null);
  const deliberateEndRef = useRef(false);
  const isBackendProcessingRef = useRef(false);
  const ttsPendingRef = useRef(false);
  const handoffOccurredRef = useRef(false);
  const chatEndRef = useRef(null);

  const ensureSessionToken = async (forceNew = false) => {
    if (sessionTokenRef.current && !forceNew) return sessionTokenRef.current;
    try {
      const res = await fetch(`${API_BASE}/api/session`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        sessionTokenRef.current = data.session_token;
        return data.session_token;
      }
    } catch {
      // Backend may not be running yet
    }
    return null;
  };

  const fetchCustomers = async () => {
    try {
      const tok = await ensureSessionToken();
      if (!tok) return;
      const res = await fetch(`${API_BASE}/api/customers?limit=15`, {
        headers: { 'X-Session-Token': tok },
      });
      if (res.ok) setCustomers(await res.json());
    } catch {
      // Backend may not be running yet
    }
  };

  const fetchAuditLogs = async () => {
    try {
      const tok = await ensureSessionToken();
      if (!tok) return;
      const res = await fetch(`${API_BASE}/api/audit-logs?limit=25`, {
        headers: { 'X-Session-Token': tok },
      });
      if (res.ok) setAuditLogs(await res.json());
    } catch {
      // Backend may not be running yet
    }
  };

  const fetchReportSummary = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/reports/summary`);
      if (res.ok) setReportSummary(await res.json());
    } catch {
      // Backend may not be running yet
    }
  };

  useEffect(() => {
    fetchCustomers();
    fetchAuditLogs();
    fetchReportSummary();
  }, []);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [transcripts, guardState]);

  const unlockAudioPlayback = () => {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (AudioCtx) {
        if (!playbackCtxRef.current || playbackCtxRef.current.state === 'closed') {
          playbackCtxRef.current = new AudioCtx();
        }
        if (playbackCtxRef.current.state === 'suspended') {
          playbackCtxRef.current.resume().catch(() => {});
        }
      }
      const audio = audioRef.current || new Audio();
      audio.muted = false;
      audioRef.current = audio;
    } catch {
      // Ignore audio unlock failures
    }
  };

  const clearInactivityTimer = () => {
    if (inactivityTimerRef.current) {
      clearTimeout(inactivityTimerRef.current);
      inactivityTimerRef.current = null;
    }
  };

  const scheduleInactivityTimer = () => {
    clearInactivityTimer();
    if (
      !callActiveRef.current ||
      isTtsPlayingRef.current ||
      ttsPendingRef.current ||
      speechActiveRef.current ||
      pendingCallEndRef.current ||
      isBackendProcessingRef.current ||
      handoffOccurredRef.current
    ) {
      return;
    }
    const stage = inactivityStageRef.current;
    if (stage === 0) {
      inactivityTimerRef.current = setTimeout(() => {
        if (
          !callActiveRef.current ||
          isTtsPlayingRef.current ||
          speechActiveRef.current ||
          pendingCallEndRef.current ||
          isBackendProcessingRef.current ||
          handoffOccurredRef.current
        ) {
          return;
        }
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
          inactivityStageRef.current = 1;
          wsRef.current.send(JSON.stringify({ type: 'inactivity_checkin' }));
        }
      }, 35000);
    } else if (stage === 1) {
      inactivityTimerRef.current = setTimeout(() => {
        if (
          !callActiveRef.current ||
          isTtsPlayingRef.current ||
          speechActiveRef.current ||
          pendingCallEndRef.current ||
          isBackendProcessingRef.current ||
          handoffOccurredRef.current
        ) {
          return;
        }
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
          inactivityStageRef.current = 2;
          wsRef.current.send(JSON.stringify({ type: 'inactivity_timeout' }));
        }
      }, 15000);
    }
  };

  const handleTtsPlaybackFinished = () => {
    isTtsPlayingRef.current = false;
    ttsCooldownUntilRef.current = performance.now() + 400;
    if (pendingCallEndTimerRef.current) {
      clearTimeout(pendingCallEndTimerRef.current);
      pendingCallEndTimerRef.current = null;
    }
    if (pendingCallEndRef.current) {
      pendingCallEndRef.current = false;
      endCall(pendingCallEndReasonRef.current || 'call_ended');
      return;
    }
    scheduleInactivityTimer();
  };

  const stopTtsPlayback = () => {
    ttsQueueTokenRef.current += 1;
    audioClipQueueRef.current = [];
    isDrainingQueueRef.current = false;
    streamingClipsExpectedRef.current = false;
    isTtsPlayingRef.current = false;
    if (playbackSourceRef.current) {
      try {
        playbackSourceRef.current.onended = null;
        playbackSourceRef.current.stop();
      } catch {
        // Ignore if already stopped
      }
      playbackSourceRef.current = null;
    }
    if (audioRef.current) {
      audioRef.current.pause();
      if (audioRef.current.src && audioRef.current.src.startsWith('blob:')) {
        URL.revokeObjectURL(audioRef.current.src);
      }
      audioRef.current.removeAttribute('src');
    }
    if ('speechSynthesis' in window) window.speechSynthesis.cancel();
  };

  const playWavBase64 = async (base64Audio) => {
    stopTtsPlayback();
    isTtsPlayingRef.current = true;
    try {
      const binary = atob(base64Audio);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }

      const ctx = playbackCtxRef.current;
      if (ctx && ctx.state !== 'closed') {
        if (ctx.state === 'suspended') {
          await ctx.resume();
        }
        const audioBuffer = await ctx.decodeAudioData(bytes.buffer.slice(0));
        const source = ctx.createBufferSource();
        source.buffer = audioBuffer;
        source.connect(ctx.destination);
        source.onended = () => {
          if (playbackSourceRef.current === source) {
            playbackSourceRef.current = null;
            handleTtsPlaybackFinished();
          }
        };
        playbackSourceRef.current = source;
        source.start(0);
        return;
      }

      const blob = new Blob([bytes], { type: 'audio/wav' });
      const url = URL.createObjectURL(blob);
      const audio = audioRef.current || new Audio();
      audio.src = url;
      audio.onended = () => {
        URL.revokeObjectURL(url);
        handleTtsPlaybackFinished();
      };
      audio.onerror = () => {
        URL.revokeObjectURL(url);
        handleTtsPlaybackFinished();
      };
      audioRef.current = audio;
      await audio.play();
    } catch (err) {
      console.warn('[TTS Playback Error]', err);
      handleTtsPlaybackFinished();
    }
  };

  const playWavClipOnce = (clip) =>
    new Promise((resolve) => {
      const queueToken = ttsQueueTokenRef.current;
      const binary = atob(clip);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      const ctx = playbackCtxRef.current;
      if (ctx && ctx.state !== 'closed') {
        ctx.resume().catch(() => {});
        ctx
          .decodeAudioData(bytes.buffer.slice(0))
          .then((audioBuffer) => {
            if (!isTtsPlayingRef.current || ttsQueueTokenRef.current !== queueToken) {
              resolve();
              return;
            }
            const source = ctx.createBufferSource();
            source.buffer = audioBuffer;
            source.connect(ctx.destination);
            source.onended = () => {
              if (playbackSourceRef.current === source) playbackSourceRef.current = null;
              resolve();
            };
            playbackSourceRef.current = source;
            source.start(0);
          })
          .catch(() => resolve());
      } else {
        const blob = new Blob([bytes], { type: 'audio/wav' });
        const url = URL.createObjectURL(blob);
        const audio = audioRef.current || new Audio();
        audio.src = url;
        audio.onended = () => {
          URL.revokeObjectURL(url);
          resolve();
        };
        audio.onerror = () => {
          URL.revokeObjectURL(url);
          resolve();
        };
        audioRef.current = audio;
        audio.play().catch(() => resolve());
      }
    });

  const drainAudioClipQueue = async () => {
    if (isDrainingQueueRef.current) return;
    isDrainingQueueRef.current = true;
    const queueToken = ttsQueueTokenRef.current;
    isTtsPlayingRef.current = true;
    try {
      while (
        audioClipQueueRef.current.length > 0 &&
        isTtsPlayingRef.current &&
        ttsQueueTokenRef.current === queueToken
      ) {
        const nextClip = audioClipQueueRef.current.shift();
        if (nextClip) {
          await playWavClipOnce(nextClip);
        }
      }
    } finally {
      isDrainingQueueRef.current = false;
      if (ttsQueueTokenRef.current === queueToken && !streamingClipsExpectedRef.current && audioClipQueueRef.current.length === 0) {
        if (isTtsPlayingRef.current) {
          handleTtsPlaybackFinished();
        }
      }
    }
  };

  const playWavQueue = async (clips) => {
    stopTtsPlayback();
    if (!clips || clips.length === 0) return;
    audioClipQueueRef.current.push(...clips);
    drainAudioClipQueue();
  };

  const playTtsPayload = (data) => {
    clearInactivityTimer();
    if (data.is_stream_chunk && (data.chunk_index || 0) > 0 && data.format === 'wav' && data.audio_base64) {
      streamingClipsExpectedRef.current = !data.is_last_chunk;
      audioClipQueueRef.current.push(data.audio_base64);
      if (!isDrainingQueueRef.current) {
        drainAudioClipQueue();
      }
      return;
    }
    if (data.is_stream_chunk && (data.chunk_index || 0) === 0 && data.format === 'wav' && data.audio_base64) {
      stopTtsPlayback();
      streamingClipsExpectedRef.current = !data.is_last_chunk;
      audioClipQueueRef.current.push(data.audio_base64);
      drainAudioClipQueue();
      return;
    }
    if (data.format === 'wav' && data.audio_clips && data.audio_clips.length > 0) {
      playWavQueue(data.audio_clips);
    } else if (data.format === 'wav' && data.audio_base64) {
      playWavBase64(data.audio_base64);
    } else if (data.format === 'fallback_text' && 'speechSynthesis' in window && data.text) {
      stopTtsPlayback();
      const cleanText = data.text.replace(/[\u{1F300}-\u{1FAFF}]/gu, '');
      const utter = new SpeechSynthesisUtterance(cleanText);
      utter.lang = /[\u0A80-\u0AFF]/.test(cleanText)
        ? 'gu-IN'
        : /[\u0900-\u097F]/.test(cleanText)
          ? (detectLanguage(cleanText) === 'Marathi' ? 'mr-IN' : 'hi-IN')
          : 'en-IN';
      utter.rate = 1.05;
      utter.pitch = 1.02;
      isTtsPlayingRef.current = true;
      utter.onend = () => {
        handleTtsPlaybackFinished();
      };
      utter.onerror = () => {
        handleTtsPlaybackFinished();
      };
      utteranceRef.current = utter;
      window.speechSynthesis.speak(utter);
    }
  };

  const stopPlaybackAndBargeIn = () => {
    ttsPendingRef.current = false;
    stopTtsPlayback();
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'barge_in' }));
    }
  };

  const stopSpeechRecognitionPreview = () => {
    if (recognitionRef.current) {
      try {
        recognitionRef.current.onend = null;
        recognitionRef.current.onresult = null;
        recognitionRef.current.stop();
      } catch {
        // Ignore recognition stop errors
      }
      recognitionRef.current = null;
    }
    recognitionResultOffsetRef.current = 0;
    setLiveInterimText('');
  };

  const startSpeechRecognitionPreview = () => {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec || recognitionRef.current || !callActiveRef.current || isMutedRef.current) {
      return;
    }
    try {
      const rec = new SpeechRec();
      rec.continuous = true;
      rec.interimResults = true;
      rec.lang = 'en-IN';
      recognitionResultOffsetRef.current = 0;

      rec.onresult = (event) => {
        if (
          !callActiveRef.current ||
          isMutedRef.current ||
          isTtsPlayingRef.current ||
          performance.now() < ttsCooldownUntilRef.current
        ) {
          recognitionResultOffsetRef.current = event.results.length;
          return;
        }
        let preview = '';
        for (let i = recognitionResultOffsetRef.current; i < event.results.length; i += 1) {
          preview += event.results[i][0]?.transcript || '';
        }
        setLiveInterimText(preview.trim());
      };

      rec.onerror = () => {
        // Non-fatal: MediaRecorder + Sarvam STT remain authoritative
      };

      rec.onend = () => {
        recognitionRef.current = null;
        recognitionResultOffsetRef.current = 0;
        if (callActiveRef.current && !isMutedRef.current) {
          setTimeout(() => startSpeechRecognitionPreview(), 150);
        }
      };

      recognitionRef.current = rec;
      rec.start();
    } catch {
      recognitionRef.current = null;
    }
  };

  const sendAudioUtterance = (base64, mimeType) => {
    if (!base64 || !wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) return;
    clearInactivityTimer();
    isBackendProcessingRef.current = true;
    sendTimeRef.current = performance.now();
    wsRef.current.send(
      JSON.stringify({ type: 'audio', audio_base64: base64, mime_type: mimeType })
    );
  };

  const cleanupMicResources = () => {
    stopSpeechRecognitionPreview();
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      discardNextUtteranceRef.current = true;
      try {
        mediaRecorderRef.current.stop();
      } catch {
        // Ignore recorder stop errors
      }
    }
    mediaRecorderRef.current = null;
    speechActiveRef.current = false;
    bargeInFramesRef.current = 0;
    setIsRecording(false);
    if (audioCtxRef.current) {
      audioCtxRef.current.close().catch(() => {});
      audioCtxRef.current = null;
    }
    if (mediaStreamRef.current) {
      mediaStreamRef.current.getTracks().forEach((t) => t.stop());
      mediaStreamRef.current = null;
    }
    setMicLevel(0);
  };

  const startUtteranceRecorder = (stream) => {
    if (!stream || (mediaRecorderRef.current && mediaRecorderRef.current.state === 'recording')) {
      return;
    }
    const mimeType = MediaRecorder.isTypeSupported('audio/webm;codecs=opus')
      ? 'audio/webm;codecs=opus'
      : MediaRecorder.isTypeSupported('audio/webm')
        ? 'audio/webm'
        : '';

    const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    mediaRecorderRef.current = recorder;
    audioChunksRef.current = [];
    discardNextUtteranceRef.current = false;
    recorderStartTimeRef.current = performance.now();

    recorder.ondataavailable = (e) => {
      if (e.data && e.data.size > 0) audioChunksRef.current.push(e.data);
    };

    recorder.onstop = () => {
      const shouldDiscard = discardNextUtteranceRef.current;
      discardNextUtteranceRef.current = false;
      const usedMime = recorder.mimeType || 'audio/webm';
      const blob = new Blob(audioChunksRef.current, { type: usedMime });
      const durationMs = performance.now() - (recorderStartTimeRef.current || 0);
      audioChunksRef.current = [];

      const inTtsGate = isTtsPlayingRef.current || performance.now() < ttsCooldownUntilRef.current;
      if (
        !shouldDiscard &&
        !inTtsGate &&
        callActiveRef.current &&
        !isMutedRef.current &&
        blob.size >= 3072 &&
        durationMs >= 400 &&
        wsRef.current &&
        wsRef.current.readyState === WebSocket.OPEN
      ) {
        setLiveInterimText('');
        if (recognitionRef.current) {
          try {
            recognitionRef.current.stop();
          } catch {
            // Ignore
          }
        }
        const reader = new FileReader();
        reader.onloadend = () => {
          const base64 = String(reader.result || '').split(',')[1] || '';
          if (base64) {
            sendAudioUtterance(base64, usedMime);
          }
        };
        reader.readAsDataURL(blob);
      }
    };

    recorder.start();
    setIsRecording(true);
  };

  const startHandsFreeMic = async () => {
    setMicError('');
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setMicError(
        'Microphone unavailable in this view. Open http://localhost:5173 in Chrome/Edge and allow mic access.'
      );
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
      if (!callActiveRef.current) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      mediaStreamRef.current = stream;

      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;

      const ctx = new AudioCtx();
      if (ctx.state === 'suspended') {
        await ctx.resume().catch(() => {});
      }
      audioCtxRef.current = ctx;
      const src = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 1024;
      src.connect(analyser);

      const timeBuf = new Float32Array(analyser.fftSize);
      const SILENCE_DURATION_MS = 1200;
      const MAX_UTTERANCE_MS = 12000;
      const MIN_SPEECH_MS = 400;
      const CALIBRATION_MS = 300;

      let calibrated = false;
      let calibrationElapsedMs = 0;
      let lastFrameTime = performance.now();
      let noiseSamples = [];
      let speechThreshold = 0.025;
      let silenceThreshold = 0.018;
      let bargeInThreshold = 0.07;
      let noiseFloorGate = 0.018;
      let utterancePeakRms = 0;

      startSpeechRecognitionPreview();

      const vadLoop = () => {
        if (!callActiveRef.current || !audioCtxRef.current) return;

        const now = performance.now();
        const dt = Math.min(100, Math.max(0, now - lastFrameTime));
        lastFrameTime = now;

        if (isMutedRef.current) {
          setMicLevel(0);
          bargeInFramesRef.current = 0;
          if (speechActiveRef.current) {
            speechActiveRef.current = false;
            setIsRecording(false);
            if (mediaRecorderRef.current && mediaRecorderRef.current.state === 'recording') {
              discardNextUtteranceRef.current = true;
              mediaRecorderRef.current.stop();
            }
          }
          rafRef.current = requestAnimationFrame(vadLoop);
          return;
        }

        analyser.getFloatTimeDomainData(timeBuf);
        let sumSq = 0;
        for (let i = 0; i < timeBuf.length; i += 1) {
          sumSq += timeBuf[i] * timeBuf[i];
        }
        const rms = Math.sqrt(sumSq / timeBuf.length);
        setMicLevel(Math.min(100, Math.round(rms * 500)));

        const inTtsOrCooldown = isTtsPlayingRef.current || now < ttsCooldownUntilRef.current;

        if (!calibrated && !inTtsOrCooldown) {
          noiseSamples.push(rms);
          calibrationElapsedMs += dt;
          if (calibrationElapsedMs >= CALIBRATION_MS && noiseSamples.length >= 10) {
            const avgNoise =
              noiseSamples.reduce((acc, v) => acc + v, 0) / noiseSamples.length;
            speechThreshold = Math.max(0.015, Math.min(0.08, avgNoise * 2.8 + 0.008));
            silenceThreshold = Math.max(0.01, speechThreshold * 0.72);
            bargeInThreshold = Math.max(0.065, speechThreshold * 2.4);
            noiseFloorGate = Math.max(0.018, avgNoise * 2.2);
            calibrated = true;
            console.info(
              `[VAD] Calibrated ambient=${avgNoise.toFixed(4)} speech=${speechThreshold.toFixed(4)} silence=${silenceThreshold.toFixed(4)}`
            );
          }
        }

        if (inTtsOrCooldown) {
          // Strictly gate mic capture during bot TTS playback + 400ms echo cooldown
          bargeInStartTimeRef.current = 0;
          bargeInFramesRef.current = 0;
          setMicLevel(0);
          if (speechActiveRef.current) {
            speechActiveRef.current = false;
            setIsRecording(false);
            if (mediaRecorderRef.current && mediaRecorderRef.current.state === 'recording') {
              discardNextUtteranceRef.current = true;
              mediaRecorderRef.current.stop();
            }
          }
        } else {
          bargeInStartTimeRef.current = 0;
          bargeInFramesRef.current = 0;
          if (!speechActiveRef.current) {
            if (rms >= speechThreshold) {
              clearInactivityTimer();
              inactivityStageRef.current = 0;
              speechActiveRef.current = true;
              speechStartTimeRef.current = now;
              lastSpeechTimeRef.current = now;
              utterancePeakRms = rms;
              startUtteranceRecorder(stream);
            }
          } else {
            if (rms > utterancePeakRms) {
              utterancePeakRms = rms;
            }
            if (rms >= silenceThreshold) {
              lastSpeechTimeRef.current = now;
            }
            const silenceElapsed = now - lastSpeechTimeRef.current;
            const utteranceElapsed = now - speechStartTimeRef.current;
            if (silenceElapsed >= SILENCE_DURATION_MS || utteranceElapsed >= MAX_UTTERANCE_MS) {
              const speechDuration = lastSpeechTimeRef.current - speechStartTimeRef.current;
              speechActiveRef.current = false;
              setIsRecording(false);
              if (mediaRecorderRef.current && mediaRecorderRef.current.state === 'recording') {
                if (
                  utteranceElapsed < MAX_UTTERANCE_MS &&
                  (speechDuration < MIN_SPEECH_MS || utterancePeakRms < noiseFloorGate)
                ) {
                  discardNextUtteranceRef.current = true;
                }
                mediaRecorderRef.current.stop();
              }
            }
          }
        }

        rafRef.current = requestAnimationFrame(vadLoop);
      };

      rafRef.current = requestAnimationFrame(vadLoop);
    } catch {
      cleanupMicResources();
      setMicError(
        'Microphone permission denied or unavailable. Open http://localhost:5173 in Chrome/Edge and allow mic access.'
      );
    }
  };

  const connectCallWebSocket = (tok) => {
    const params = new URLSearchParams();
    if (tok) params.set('token', tok);
    if (sessionIdRef.current) params.set('session_id', sessionIdRef.current);
    const qs = params.toString();
    const wsUrl = qs ? `${WS_URL}?${qs}` : WS_URL;
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      callActiveRef.current = true;
      setCallActive(true);
      if (heartbeatRef.current) clearInterval(heartbeatRef.current);
      heartbeatRef.current = setInterval(() => {
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
          wsRef.current.send(JSON.stringify({ type: 'ping' }));
        }
      }, 15000);
    };

    ws.onmessage = (event) => {
      const data = JSON.parse(event.data);
      if (data.event === 'pong') {
        return;
      }
      if (data.event === 'turn_complete') {
        isBackendProcessingRef.current = false;
        ttsPendingRef.current = false;
        streamingClipsExpectedRef.current = false;
        fetchReportSummary();
        if (!isTtsPlayingRef.current && !isDrainingQueueRef.current && !handoffOccurredRef.current) {
          scheduleInactivityTimer();
        }
        return;
      }
      if (data.event === 'transcript') {
        if (data.role === 'user') {
          setLiveInterimText('');
          clearInactivityTimer();
          inactivityStageRef.current = 0;
        }
        if (data.role === 'assistant') {
          isBackendProcessingRef.current = false;
          if (data.has_pending_tts) {
            ttsPendingRef.current = true;
          }
          if (sendTimeRef.current) {
            setLatencyMs(Math.round(performance.now() - sendTimeRef.current));
            sendTimeRef.current = null;
          }
          if (data.latency) {
            setTurnLatency(data.latency);
            if (!data.has_pending_tts) {
              fetchReportSummary();
            }
          }
        }
        setLanguage(data.language || detectLanguage(data.text || ''));
        setTranscripts((prev) => [
          ...prev,
          { role: data.role, text: data.text, time: nowTime() },
        ]);
        if (data.role === 'assistant' && (data.audio_base64 || (data.audio_clips && data.audio_clips.length > 0) || data.format === 'fallback_text')) {
          ttsPendingRef.current = false;
          playTtsPayload(data);
        }
      } else if (data.type === 'call_ended' || data.event === 'call_ended') {
        const endReason = data.reason || 'call_ended';
        pendingCallEndRef.current = true;
        pendingCallEndReasonRef.current = endReason;
        clearInactivityTimer();
        if (pendingCallEndTimerRef.current) {
          clearTimeout(pendingCallEndTimerRef.current);
          pendingCallEndTimerRef.current = null;
        }
        if (!isTtsPlayingRef.current) {
          pendingCallEndRef.current = false;
          endCall(endReason);
        } else {
          // Safe fallback in case audio playback is blocked or muted
          pendingCallEndTimerRef.current = setTimeout(() => {
            if (pendingCallEndRef.current) {
              pendingCallEndRef.current = false;
              endCall(endReason);
            }
          }, 10000);
        }
      } else if (data.event === 'guard_update') {
        guardStateRef.current = data.state;
        setGuardState(data.state);
        setGuardPayload({
          cif_id: data.cif_id,
          active_otp: data.active_otp || null,
          pending_action: data.pending_action,
          pending_tx_action: data.pending_tx_action || null,
          last_error: data.last_error || null,
          proactive_advisory_hints: data.proactive_advisory_hints || [],
        });
        fetchAuditLogs();
      } else if (data.event === 'db_update') {
        fetchCustomers();
        fetchAuditLogs();
      } else if (data.event === 'escalation_handoff') {
        handoffOccurredRef.current = true;
        inactivityStageRef.current = 99;
        clearInactivityTimer();
        const handoff = {
          department: data.department,
          ticket_id: data.ticket_id,
          auth_state: data.auth_state,
          masked_cif: data.masked_cif,
          language: data.language,
          issue_summary: data.issue_summary,
          actions_tried: data.actions_tried,
          next_step: data.next_step,
        };
        setHandoffTicket((prev) => ({ ...(prev || {}), ...handoff }));
        setTranscripts((prev) => [...prev, { role: 'handoff', handoff, time: nowTime() }]);
        setInspectorTab('handoff');
        setShowInspector(true);
      } else if (data.event === 'escalation') {
        handoffOccurredRef.current = true;
        inactivityStageRef.current = 99;
        clearInactivityTimer();
        setHandoffTicket((prev) => ({ ...(prev || {}), ...data.ticket }));
        setInspectorTab('handoff');
        setShowInspector(true);
      } else if (data.event === 'tts_audio') {
        ttsPendingRef.current = false;
        if (data.latency) {
          setTurnLatency(data.latency);
        }
        playTtsPayload(data);
      }
    };

    ws.onclose = async () => {
      if (heartbeatRef.current) {
        clearInterval(heartbeatRef.current);
        heartbeatRef.current = null;
      }
      if (!deliberateEndRef.current && callActiveRef.current) {
        const nextTok = await ensureSessionToken(true);
        if (callActiveRef.current && !deliberateEndRef.current) {
          connectCallWebSocket(nextTok);
        }
        return;
      }
      clearInactivityTimer();
      callActiveRef.current = false;
      cleanupMicResources();
      stopTtsPlayback();
      setIsMuted(false);
      isMutedRef.current = false;
      setCallActive(false);
    };
  };

  const startCall = async () => {
    unlockAudioPlayback();
    cleanupMicResources();
    clearInactivityTimer();
    deliberateEndRef.current = false;
    pendingCallEndRef.current = false;
    isBackendProcessingRef.current = false;
    ttsPendingRef.current = false;
    handoffOccurredRef.current = false;
    if (pendingCallEndTimerRef.current) {
      clearTimeout(pendingCallEndTimerRef.current);
      pendingCallEndTimerRef.current = null;
    }
    setCallEndedStatus(null);
    inactivityStageRef.current = 0;
    sessionIdRef.current =
      typeof crypto !== 'undefined' && crypto.randomUUID
        ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
        : Math.random().toString(36).slice(2, 14);
    setActiveSessionId(sessionIdRef.current);
    if (wsRef.current) {
      const oldWs = wsRef.current;
      wsRef.current = null;
      oldWs.onclose = null;
      oldWs.close();
    }

    callActiveRef.current = true;
    isMutedRef.current = false;
    setIsMuted(false);
    setCallActive(true);
    setTranscripts([]);
    setHandoffTicket(null);
    setInlineInput('');
    setMicError('');

    startHandsFreeMic();
    const tok = await ensureSessionToken(true);
    if (!callActiveRef.current) return;

    connectCallWebSocket(tok);
  };

  const endCall = (endedReason = null) => {
    deliberateEndRef.current = true;
    pendingCallEndRef.current = false;
    if (pendingCallEndTimerRef.current) {
      clearTimeout(pendingCallEndTimerRef.current);
      pendingCallEndTimerRef.current = null;
    }
    inactivityStageRef.current = 0;
    isBackendProcessingRef.current = false;
    ttsPendingRef.current = false;
    handoffOccurredRef.current = false;
    sessionIdRef.current = null;
    clearInactivityTimer();
    if (heartbeatRef.current) {
      clearInterval(heartbeatRef.current);
      heartbeatRef.current = null;
    }
    callActiveRef.current = false;
    cleanupMicResources();
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    stopPlaybackAndBargeIn();
    if (playbackCtxRef.current) {
      playbackCtxRef.current.close().catch(() => {});
      playbackCtxRef.current = null;
    }
    isMutedRef.current = false;
    setIsMuted(false);
    setCallActive(false);
    setCallEndedStatus(typeof endedReason === 'string' && endedReason ? endedReason : 'ended');
  };

  const resetSession = () => {
    endCall(null);
    setCallEndedStatus(null);
    setTranscripts([]);
    setGuardState('UNVERIFIED');
    setGuardPayload({ cif_id: null, pending_action: null, proactive_advisory_hints: [] });
    setHandoffTicket(null);
    setLatencyMs(null);
  };

  const sendMessageText = (text) => {
    const trimmed = text.trim();
    if (!trimmed || !wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) return;
    clearInactivityTimer();
    inactivityStageRef.current = 0;
    isBackendProcessingRef.current = true;
    stopPlaybackAndBargeIn();
    sendTimeRef.current = performance.now();
    wsRef.current.send(JSON.stringify({ type: 'text', text: trimmed }));
  };

  const sendText = (e) => {
    e.preventDefault();
    sendMessageText(inputText);
    setInputText('');
  };

  const toggleMute = () => {
    if (!callActive) return;
    const nextMuted = !isMuted;
    isMutedRef.current = nextMuted;
    setIsMuted(nextMuted);

    if (mediaStreamRef.current) {
      mediaStreamRef.current.getAudioTracks().forEach((track) => {
        track.enabled = !nextMuted;
      });
    }

    if (nextMuted) {
      clearInactivityTimer();
      stopSpeechRecognitionPreview();
      if (speechActiveRef.current) {
        speechActiveRef.current = false;
        setIsRecording(false);
        if (mediaRecorderRef.current && mediaRecorderRef.current.state === 'recording') {
          discardNextUtteranceRef.current = true;
          mediaRecorderRef.current.stop();
        }
      }
    } else {
      startSpeechRecognitionPreview();
      scheduleInactivityTimer();
    }
  };

  const lastAssistantMsg = [...transcripts].reverse().find((t) => t.role === 'assistant')?.text || '';
  const asksForOtp = callActive && (guardState === 'ASK_OTP' || guardState === 'OTP_SENT');
  const asksForConfirm = callActive && guardState === 'AWAITING_CONFIRMATION';
  const asksForMobile =
    callActive &&
    guardState === 'UNVERIFIED' &&
    /\b(mobile|number|cif|otp|verify|identity)\b/i.test(lastAssistantMsg);

  return (
    <div className="h-screen flex flex-col bg-[#FAF9FC] text-[#3D1D5C] overflow-hidden">
      {/* TOP HEADER BAR — AU Royal Purple */}
      <header className="bg-[#5A2D82] text-white px-5 py-3 flex items-center justify-between shadow-sm shrink-0">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-white/15 border border-white/20 flex items-center justify-center font-bold text-base tracking-tight">
            <span className="text-[#F58220]">AU</span>
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-base tracking-wide text-[#F58220]">AU</span>
              <span className="font-bold text-base tracking-wide text-white">SANKALP</span>
            </div>
            <p className="text-[11px] text-purple-200/90">AU Small Finance Bank</p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span className="inline-flex items-center gap-2 rounded-full bg-[#F58220]/20 border border-[#F58220]/50 px-3 py-1 text-xs font-medium text-[#FFD9B3]">
            <span
              className={`h-2 w-2 rounded-full ${
                callActive ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)] animate-pulse' : 'bg-white/40'
              }`}
            />
            {language}
          </span>
          <button
            onClick={() => setShowInspector(!showInspector)}
            className="inline-flex items-center gap-1.5 rounded-full bg-white/15 hover:bg-white/25 border border-white/25 px-3 py-1.5 text-xs font-medium text-white transition"
            title="Toggle Inspector Panel"
          >
            {showInspector ? (
              <>
                <PanelRightClose className="h-3.5 w-3.5" /> Hide Inspector
              </>
            ) : (
              <>
                <PanelRightOpen className="h-3.5 w-3.5" /> Show Inspector
              </>
            )}
          </button>
        </div>
      </header>

      {/* MAIN BODY */}
      <div className="flex-1 flex overflow-hidden">
        {/* MAIN STAGE: Clean AURO Voice & Chat Interface (~62% when inspector open) */}
        <section
          className={`flex flex-col bg-[#FAF9FC] transition-all duration-200 ${
            showInspector ? 'w-full lg:w-[62%]' : 'w-full'
          }`}
        >
          {/* Mic Error Banner */}
          {micError && (
            <div className="mx-5 mt-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-700">
              {micError}
            </div>
          )}

          {/* Chat Stream */}
          <div className="flex-1 overflow-y-auto px-5 py-6 space-y-4">
            {transcripts.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto">
                <div className="h-14 w-14 rounded-2xl bg-[#FFF4E6] border border-[#F58220]/30 flex items-center justify-center mb-4 shadow-sm">
                  <Sparkles className="h-7 w-7 text-[#F58220]" />
                </div>
                <h2 className="text-lg font-bold text-[#3D1D5C]">
                  Namaste! Welcome to AU SANKALP
                </h2>
                <p className="text-xs text-[#6B5485] mt-1.5 leading-relaxed">
                  Click <strong className="text-[#5A2D82]">Start Call</strong> below to speak or type in
                  English, Hindi, or Hinglish. Try asking about FD rates, checking your balance, or
                  managing your Debit Card.
                </p>
                {!callActive && (
                  <button
                    onClick={startCall}
                    className="mt-5 inline-flex items-center gap-2 rounded-full bg-[#5A2D82] hover:bg-[#49226B] px-6 py-2.5 text-sm font-semibold text-white shadow-sm transition"
                  >
                    <Phone className="h-4 w-4 text-[#F58220]" /> Start Inbound Call
                  </button>
                )}
              </div>
            ) : (
              transcripts.map((t, idx) =>
                t.role === 'handoff' && t.handoff ? (
                  <div key={idx} className="ml-9 max-w-md rounded-2xl bg-white border border-rose-300 p-4 shadow-sm space-y-2 text-xs text-[#3D1D5C]">
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 font-bold text-rose-700">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        Human Agent Handoff
                      </span>
                      <span className="rounded-full bg-rose-100 px-2.5 py-0.5 text-[10px] font-semibold text-rose-800">
                        {t.handoff.department}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-1.5 text-[11px] bg-[#FAF9FC] rounded-xl p-2.5 border border-[#E5DFF0]">
                      <div>
                        <span className="text-[#7A6591]">Ticket ID:</span>{' '}
                        <span className="font-mono font-semibold">{t.handoff.ticket_id}</span>
                      </div>
                      <div>
                        <span className="text-[#7A6591]">Language:</span>{' '}
                        <span className="font-semibold">{t.handoff.language}</span>
                      </div>
                      <div className="col-span-2">
                        <span className="text-[#7A6591]">Verification:</span>{' '}
                        <span className="font-semibold">{t.handoff.auth_state}</span> • CIF:{' '}
                        <span className="font-mono">{t.handoff.masked_cif || 'Unverified'}</span>
                      </div>
                    </div>
                    <p className="text-[11px]">
                      <strong>Issue Summary:</strong> {t.handoff.issue_summary}
                    </p>
                    <p className="text-[11px] text-[#5A2D82]">
                      <strong>Actions Completed:</strong> {t.handoff.actions_tried}
                    </p>
                    <span className="block text-[10px] text-[#7A6591] text-right">{t.time}</span>
                  </div>
                ) : (
                  <div
                    key={idx}
                    className={`flex ${t.role === 'user' ? 'justify-end' : 'justify-start'}`}
                  >
                    {t.role === 'assistant' && (
                      <div className="h-7 w-7 rounded-full bg-[#5A2D82] text-white text-[11px] font-bold flex items-center justify-center mr-2.5 mt-1 shrink-0 shadow-sm">
                        AU
                      </div>
                    )}
                    <div
                      className={`max-w-[78%] rounded-2xl px-4 py-3 text-sm leading-relaxed shadow-sm ${
                        t.role === 'user'
                          ? 'bg-[#EDE7F6] text-[#3D1D5C] rounded-br-sm'
                          : 'bg-[#FFF4E6] text-[#3D1D5C] border border-[#F58220]/20 rounded-bl-sm'
                      }`}
                    >
                      <p>{t.text}</p>
                      <span className="block text-[10px] text-[#7A6591] mt-1 text-right">
                        {t.time}
                      </span>
                    </div>
                  </div>
                )
              )
            )}

            {/* Inline Interactive Card: Mobile / CIF */}
            {asksForMobile && (
              <div className="ml-9 max-w-sm rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-sm space-y-2.5">
                <p className="text-xs font-semibold text-[#5A2D82]">
                  Verify Your Identity (Mobile or CIF)
                </p>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={inlineInput}
                    onChange={(e) => {
                      setInlineInput(e.target.value);
                      inactivityStageRef.current = 0;
                      scheduleInactivityTimer();
                    }}
                    placeholder="e.g. 7107420369 or CIF100001"
                    className="flex-1 rounded-xl border border-[#5A2D82]/40 bg-[#FAF9FC] px-3 py-1.5 text-xs text-[#3D1D5C] focus:outline-none focus:border-[#5A2D82]"
                  />
                  <button
                    onClick={() => {
                      sendMessageText(inlineInput);
                      setInlineInput('');
                    }}
                    className="rounded-full bg-[#5A2D82] hover:bg-[#49226B] px-4 py-1.5 text-xs font-semibold text-white transition"
                  >
                    Submit
                  </button>
                </div>
              </div>
            )}

            {/* Inline Interactive Card: OTP */}
            {asksForOtp && (
              <div className="ml-9 max-w-sm rounded-2xl bg-[#FFF4E6] border border-[#F58220]/40 p-4 shadow-sm space-y-2.5">
                <p className="text-xs font-semibold text-[#3D1D5C]">
                  Enter 4 or 6-digit OTP (Demo: 123456)
                </p>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={inlineInput}
                    onChange={(e) => {
                      setInlineInput(e.target.value);
                      inactivityStageRef.current = 0;
                      scheduleInactivityTimer();
                    }}
                    placeholder="Enter OTP..."
                    className="flex-1 rounded-xl border border-[#5A2D82]/40 bg-white px-3 py-1.5 text-xs text-[#3D1D5C] focus:outline-none focus:border-[#5A2D82]"
                  />
                  <button
                    onClick={() => {
                      sendMessageText(`My OTP is ${inlineInput}`);
                      setInlineInput('');
                    }}
                    className="rounded-full bg-[#5A2D82] hover:bg-[#49226B] px-4 py-1.5 text-xs font-semibold text-white transition"
                  >
                    Verify OTP
                  </button>
                </div>
              </div>
            )}

            {/* Inline Interactive Card: Sensitive Action Confirmation */}
            {asksForConfirm && (
              <div className="ml-9 max-w-sm rounded-2xl bg-white border border-[#F58220]/50 p-4 shadow-sm space-y-3">
                <p className="text-xs font-semibold text-[#3D1D5C]">
                  Confirm Action:{' '}
                  <span className="text-[#5A2D82]">
                    {guardPayload.pending_action?.action_type} ({guardPayload.pending_action?.target})
                  </span>
                </p>
                <div className="flex gap-2">
                  <button
                    onClick={() => sendMessageText('Yes')}
                    className="flex-1 rounded-full bg-[#5A2D82] hover:bg-[#49226B] py-1.5 text-xs font-semibold text-white transition"
                  >
                    Yes, Confirm
                  </button>
                  <button
                    onClick={() => sendMessageText('No')}
                    className="flex-1 rounded-full border border-[#E5DFF0] bg-[#FAF9FC] hover:bg-slate-100 py-1.5 text-xs font-semibold text-[#3D1D5C] transition"
                  >
                    No, Cancel
                  </button>
                </div>
              </div>
            )}

            {/* Live Interim Transcript Preview Bubble */}
            {callActive && liveInterimText && (
              <div className="flex items-start gap-2.5 justify-end">
                <div className="max-w-[78%] rounded-2xl rounded-tr-sm px-4 py-2.5 text-sm leading-relaxed shadow-sm bg-[#5A2D82]/60 text-white/95 backdrop-blur-sm border border-[#5A2D82]/30 italic">
                  <p className="whitespace-pre-wrap">{liveInterimText}</p>
                  <p className="text-[10px] mt-1 text-purple-100/80">Listening live...</p>
                </div>
                <div className="h-7 w-7 rounded-full bg-[#F58220]/70 text-white flex items-center justify-center text-xs font-bold shrink-0 mt-0.5">
                  You
                </div>
              </div>
            )}

            <div ref={chatEndRef} />
          </div>

          {/* Subtle Call Ended Status Pill */}
          {!callActive && callEndedStatus && (
            <div className="px-5 pb-2 flex justify-center">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-white border border-[#E5DFF0] px-3 py-1 text-[11px] font-medium text-[#6B5485] shadow-xs">
                <span className="h-1.5 w-1.5 rounded-full bg-[#8E7AA3]" />
                Call ended
              </span>
            </div>
          )}

          {/* BOTTOM DOCKED BAR — Pure White */}
          <form
            onSubmit={sendText}
            className="bg-white border-t border-[#E5DFF0] px-4 py-3 flex items-center gap-2.5 shrink-0"
          >
            <button
              type="button"
              onClick={resetSession}
              className="h-10 w-10 rounded-full border border-[#E5DFF0] bg-[#FAF9FC] hover:bg-[#EDE7F6] text-[#5A2D82] flex items-center justify-center transition shrink-0"
              title="Reset Session"
            >
              <Home className="h-4 w-4" />
            </button>

            <input
              type="text"
              value={inputText}
              onChange={(e) => {
                setInputText(e.target.value);
                inactivityStageRef.current = 0;
                scheduleInactivityTimer();
              }}
              placeholder={
                !callActive
                  ? 'Click Start Call to begin...'
                  : isMuted
                    ? 'Microphone muted — type or click Unmute'
                    : 'Listening hands-free... or type here'
              }
              disabled={!callActive}
              className="flex-1 rounded-full border border-[#E5DFF0] bg-[#FAF9FC] px-4 py-2.5 text-sm text-[#3D1D5C] placeholder-[#8E7AA3] focus:outline-none focus:border-[#5A2D82] disabled:opacity-50"
            />

            {/* Minimal Audio Wave when listening */}
            {isRecording && (
              <div className="hidden sm:flex items-center gap-0.5 h-7 px-2 rounded-full bg-[#FFF4E6] border border-[#F58220]/40">
                {Array.from({ length: 8 }).map((_, i) => (
                  <div
                    key={i}
                    className="w-1 rounded-full bg-[#F58220] transition-all duration-75"
                    style={{
                      height: `${Math.max(25, Math.min(95, micLevel * (0.6 + (i % 3) * 0.25)))}%`,
                    }}
                  />
                ))}
              </div>
            )}

            {/* Start/End Call Button */}
            {!callActive ? (
              <button
                type="button"
                onClick={startCall}
                className="rounded-full bg-[#5A2D82] hover:bg-[#49226B] px-4 py-2.5 text-xs font-semibold text-white inline-flex items-center gap-1.5 shadow-sm transition shrink-0"
              >
                <Phone className="h-3.5 w-3.5 text-[#F58220]" /> Start Call
              </button>
            ) : (
              <button
                type="button"
                onClick={endCall}
                className="rounded-full bg-rose-600 hover:bg-rose-500 px-3.5 py-2.5 text-xs font-semibold text-white inline-flex items-center gap-1.5 shadow-sm transition shrink-0"
                title="End Call"
              >
                <PhoneOff className="h-3.5 w-3.5" /> End Call
              </button>
            )}

            {/* Single Mute / Unmute Toggle */}
            <button
              type="button"
              onClick={toggleMute}
              disabled={!callActive}
              className={`h-10 px-3.5 rounded-full font-semibold text-xs inline-flex items-center gap-1.5 transition shrink-0 border ${
                !callActive
                  ? 'bg-[#FAF9FC] text-[#8E7AA3] border-[#E5DFF0] opacity-40 cursor-not-allowed'
                  : isMuted
                    ? 'bg-rose-50 text-rose-600 border-rose-300 hover:bg-rose-100'
                    : 'bg-[#FFF4E6] text-[#5A2D82] border-[#F58220]/40 hover:bg-[#FFE8CC]'
              }`}
              title={isMuted ? 'Click to Unmute' : 'Click to Mute'}
            >
              {isMuted ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
              <span className="hidden md:inline">{isMuted ? 'Muted' : 'Mute'}</span>
            </button>

            {/* Circular Purple Send Button */}
            <button
              type="submit"
              disabled={!callActive || !inputText.trim()}
              className="h-10 w-10 rounded-full bg-[#5A2D82] hover:bg-[#49226B] text-white flex items-center justify-center disabled:opacity-40 shadow-sm transition shrink-0"
              title="Send Message"
            >
              <Send className="h-4 w-4" />
            </button>
          </form>
        </section>

        {/* COLLAPSIBLE JUDGE INSPECTOR SIDEBAR (~38% width) */}
        {showInspector && (
          <aside className="hidden lg:flex lg:w-[38%] flex-col border-l border-[#E5DFF0] bg-white">
            {/* Inspector Tabs */}
            <div className="px-4 pt-3 border-b border-[#E5DFF0] flex gap-2">
              <button
                onClick={() => setInspectorTab('security')}
                className={`px-3 py-2 text-xs font-semibold rounded-t-lg border-b-2 inline-flex items-center gap-1.5 transition ${
                  inspectorTab === 'security'
                    ? 'border-[#5A2D82] text-[#5A2D82] bg-[#FAF9FC]'
                    : 'border-transparent text-[#7A6591] hover:text-[#3D1D5C]'
                }`}
              >
                <ShieldCheck className="h-3.5 w-3.5" /> Security &amp; Advice
              </button>
              <button
                onClick={() => setInspectorTab('banking')}
                className={`px-3 py-2 text-xs font-semibold rounded-t-lg border-b-2 inline-flex items-center gap-1.5 transition ${
                  inspectorTab === 'banking'
                    ? 'border-[#5A2D82] text-[#5A2D82] bg-[#FAF9FC]'
                    : 'border-transparent text-[#7A6591] hover:text-[#3D1D5C]'
                }`}
              >
                <Users className="h-3.5 w-3.5" /> Core Banking
              </button>
              <button
                onClick={() => setInspectorTab('handoff')}
                className={`px-3 py-2 text-xs font-semibold rounded-t-lg border-b-2 inline-flex items-center gap-1.5 transition ${
                  inspectorTab === 'handoff'
                    ? 'border-[#5A2D82] text-[#5A2D82] bg-[#FAF9FC]'
                    : 'border-transparent text-[#7A6591] hover:text-[#3D1D5C]'
                }`}
              >
                <FileText className="h-3.5 w-3.5" /> Handoff &amp; Audit
                {handoffTicket && <span className="h-2 w-2 rounded-full bg-rose-500" />}
              </button>
              <button
                onClick={() => {
                  setInspectorTab('reports');
                  fetchReportSummary();
                }}
                className={`px-3 py-2 text-xs font-semibold rounded-t-lg border-b-2 inline-flex items-center gap-1.5 transition ${
                  inspectorTab === 'reports'
                    ? 'border-[#5A2D82] text-[#5A2D82] bg-[#FAF9FC]'
                    : 'border-transparent text-[#7A6591] hover:text-[#3D1D5C]'
                }`}
              >
                <Clock className="h-3.5 w-3.5" /> Reporting &amp; Audit
              </button>
            </div>

            {/* Inspector Body */}
            <div className="flex-1 overflow-y-auto p-4 space-y-4 bg-[#FAF9FC]">
              {inspectorTab === 'security' && (
                <>
                  {/* 5-Step SessionGuard Pill Tracker */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-[#3D1D5C]">
                        SessionGuard State Machine
                      </span>
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#7A6591]">
                        <Clock className="h-3 w-3" />
                        {latencyMs !== null ? `${latencyMs} ms` : '— ms'}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {GUARD_STEPS.map((step) => {
                        const active = guardState === step;
                        return (
                          <span
                            key={step}
                            className={`rounded-full px-2.5 py-1 text-[10px] font-semibold border transition ${
                              active
                                ? 'bg-[#5A2D82] text-white border-[#5A2D82]'
                                : 'bg-[#FAF9FC] text-[#8E7AA3] border-[#E5DFF0]'
                            }`}
                          >
                            {step}
                          </span>
                        );
                      })}
                    </div>
                    <div className="pt-2 border-t border-[#E5DFF0] flex flex-wrap gap-2 text-xs">
                      <span className="rounded-full bg-[#EDE7F6] px-3 py-1 text-[11px] font-medium text-[#3D1D5C]">
                        CIF: {guardPayload.cif_id || 'Unverified'}
                      </span>
                      {guardPayload.active_otp && (
                        <span className="rounded-full bg-amber-50 border border-amber-300 px-3 py-1 text-[11px] font-semibold text-amber-800">
                          Active OTP: {guardPayload.active_otp}
                        </span>
                      )}
                      {guardPayload.pending_action && (
                        <span className="rounded-full bg-[#FFF4E6] border border-[#F58220]/40 px-3 py-1 text-[11px] font-medium text-[#3D1D5C]">
                          Pending: {guardPayload.pending_action.action_type} (
                          {guardPayload.pending_action.target})
                        </span>
                      )}
                      {guardPayload.pending_tx_action && (
                        <span className="rounded-full bg-indigo-50 border border-indigo-200 px-3 py-1 text-[11px] font-medium text-indigo-800">
                          TX OTP Pending: {guardPayload.pending_tx_action}
                        </span>
                      )}
                      {guardPayload.last_error && (
                        <div className="w-full rounded-xl bg-rose-50 border border-rose-200 px-3 py-2 text-[11px] text-rose-700 font-mono break-all">
                          Last Error: {guardPayload.last_error}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Proactive FD/EMI Advice Callouts */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-2.5">
                    <span className="text-xs font-bold text-[#3D1D5C] flex items-center gap-1.5">
                      <Sparkles className="h-3.5 w-3.5 text-[#F58220]" />
                      Proactive Advisory Hints
                    </span>
                    {guardPayload.proactive_advisory_hints.length === 0 ? (
                      <p className="text-xs text-[#7A6591]">
                        Authenticate a customer (e.g. 7107420369 / CIF100001) to view personalized
                        FD, EMI, and card security advice.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {guardPayload.proactive_advisory_hints.map((hint, idx) => (
                          <div
                            key={idx}
                            className="rounded-xl bg-[#FFF4E6] border border-[#F58220]/30 p-3 text-xs text-[#3D1D5C] flex items-start gap-2"
                          >
                            <CheckCircle2 className="h-4 w-4 text-[#F58220] shrink-0 mt-0.5" />
                            <span>{hint}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Active KB Source Citation */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-1.5">
                    <span className="text-xs font-bold text-[#3D1D5C] flex items-center gap-1.5">
                      <BookOpen className="h-3.5 w-3.5 text-[#5A2D82]" />
                      Verified Knowledge Base
                    </span>
                    <p className="text-[11px] font-mono text-[#5A2D82]">
                      data/kb_clean/kb_index.json
                    </p>
                    <p className="text-xs text-[#6B5485]">
                      Official AU Bank KB: rates-at-a-glance (23 Apr 2026), CASA+TD KB, Assets KB &amp;
                      MF/HI/LI 3-in-1 KB.
                    </p>
                  </div>
                </>
              )}

              {inspectorTab === 'banking' && (
                <div className="space-y-2.5">
                  {customers.map((c) => (
                    <div
                      key={c.cif_id}
                      className="rounded-2xl bg-white border border-[#E5DFF0] p-3.5 shadow-xs flex items-center justify-between"
                    >
                      <div>
                        <p className="text-xs font-bold text-[#3D1D5C]">
                          {c.name}{' '}
                          <span className="font-mono font-normal text-[#7A6591]">({c.cif_id})</span>
                        </p>
                        <p className="text-[11px] text-[#6B5485] mt-0.5">
                          SA1 {c.sa1} ({c.sa1_type}) • ₹
                          {Number(c.sa1_balance || 0).toLocaleString('en-IN')}
                        </p>
                      </div>
                      <div className="text-right space-y-1">
                        <span className="block text-[11px] text-[#7A6591]">
                          Card {c.debit_card}
                        </span>
                        <span
                          className={`inline-block rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                            String(c.ecom_status || '').toUpperCase() === 'ENABLED'
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : 'bg-rose-50 text-rose-700 border border-rose-200'
                          }`}
                        >
                          ECOM: {c.ecom_status}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {inspectorTab === 'handoff' && (
                <div className="space-y-4">
                  {/* Human Handoff Ticket */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs">
                    <h3 className="text-xs font-bold text-[#3D1D5C] flex items-center gap-1.5 mb-2">
                      <AlertTriangle className="h-3.5 w-3.5 text-[#F58220]" />
                      Human Handoff Ticket
                    </h3>
                    {!handoffTicket ? (
                      <p className="text-xs text-[#7A6591]">
                        No active escalation. A warm handoff ticket appears here when escalation
                        triggers.
                      </p>
                    ) : (
                      <div className="rounded-xl bg-rose-50 border border-rose-200 p-3 space-y-1.5 text-xs text-rose-900">
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-bold">{handoffTicket.ticket_id}</span>
                          <span className="rounded-full bg-rose-100 px-2.5 py-0.5 text-[10px] font-semibold text-rose-800">
                            {handoffTicket.department}
                          </span>
                        </div>
                        <p>
                          <strong>Issue Summary:</strong> {handoffTicket.issue_summary || handoffTicket.summary || handoffTicket.reason}
                        </p>
                        {handoffTicket.actions_tried && (
                          <p className="text-[11px]">
                            <strong>Actions Completed:</strong> {handoffTicket.actions_tried}
                          </p>
                        )}
                        <p className="text-[11px] text-rose-700">
                          Auth: {handoffTicket.auth_state || guardState} • CIF:{' '}
                          {handoffTicket.masked_cif || handoffTicket.cif_id || 'Unverified'} • Lang:{' '}
                          {handoffTicket.language || language}
                        </p>
                      </div>
                    )}
                  </div>

                  {/* Compliance Audit Log */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-2">
                    <h3 className="text-xs font-bold text-[#3D1D5C]">Compliance Audit Log</h3>
                    {auditLogs.map((log) => (
                      <div
                        key={log.id}
                        className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2.5 text-[11px]"
                      >
                        <div className="flex justify-between">
                          <span className="font-semibold text-[#5A2D82]">{log.action}</span>
                          <span className="text-[#8E7AA3]">{log.timestamp}</span>
                        </div>
                        <p className="text-[#3D1D5C] mt-0.5">
                          [{log.state}] {log.cif_id || 'ANON'} — {log.details}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectorTab === 'reports' && (
                <div className="space-y-4">
                  {/* Live Turn Latency Breakdown */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-bold text-[#3D1D5C] flex items-center gap-1.5">
                        <Clock className="h-3.5 w-3.5 text-[#F58220]" /> Live Turn Latency Breakdown
                      </h3>
                      <span className="text-[11px] font-semibold text-[#5A2D82]">
                        {turnLatency ? `${turnLatency.total_turn_ms} ms total` : '— ms'}
                      </span>
                    </div>
                    <div className="grid grid-cols-3 gap-2 text-[11px]">
                      {[
                        ['STT', turnLatency?.stt_ms],
                        ['RAG', turnLatency?.rag_ms],
                        ['LLM', turnLatency?.llm_ms],
                        ['DB', turnLatency?.db_ms],
                        ['TTS', turnLatency?.tts_ms],
                        ['Total', turnLatency?.total_turn_ms],
                      ].map(([label, val]) => (
                        <div key={label} className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2">
                          <span className="block text-[10px] text-[#7A6591]">{label}</span>
                          <span className="font-mono font-bold text-[#3D1D5C]">
                            {val !== undefined && val !== null ? `${val} ms` : '—'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Reporting DB Summary */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-bold text-[#3D1D5C]">Reporting DB Summary</h3>
                      <button
                        type="button"
                        onClick={fetchReportSummary}
                        className="text-[11px] font-semibold text-[#5A2D82] hover:underline"
                      >
                        Refresh
                      </button>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <div className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2.5">
                        <span className="block text-[10px] text-[#7A6591]">Total Calls</span>
                        <span className="font-bold text-[#3D1D5C]">
                          {reportSummary?.summary?.total_calls ?? 0}
                        </span>
                      </div>
                      <div className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2.5">
                        <span className="block text-[10px] text-[#7A6591]">Resolution Rate</span>
                        <span className="font-bold text-emerald-700">
                          {reportSummary?.summary?.completion_rate_pct ?? 0}%
                        </span>
                      </div>
                      <div className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2.5">
                        <span className="block text-[10px] text-[#7A6591]">Escalation Rate</span>
                        <span className="font-bold text-rose-700">
                          {reportSummary?.summary?.escalation_rate_pct ?? 0}%
                        </span>
                      </div>
                      <div className="rounded-xl bg-[#FAF9FC] border border-[#E5DFF0] p-2.5">
                        <span className="block text-[10px] text-[#7A6591]">Avg Turn Latency</span>
                        <span className="font-mono font-bold text-[#3D1D5C]">
                          {reportSummary?.summary?.avg_total_turn_ms ?? 0} ms
                        </span>
                      </div>
                    </div>

                    <div>
                      <p className="text-[11px] font-semibold text-[#3D1D5C] mb-1">Language Mix</p>
                      <div className="flex flex-wrap gap-1.5">
                        {(reportSummary?.language_distribution || []).map((l) => (
                          <span
                            key={l.language}
                            className="rounded-full bg-[#EDE7F6] px-2.5 py-0.5 text-[10px] font-semibold text-[#5A2D82]"
                          >
                            {l.language}: {l.turns}
                          </span>
                        ))}
                        {(!reportSummary?.language_distribution || reportSummary.language_distribution.length === 0) && (
                          <span className="text-[11px] text-[#7A6591]">No turns recorded yet.</span>
                        )}
                      </div>
                    </div>

                    <div>
                      <p className="text-[11px] font-semibold text-[#3D1D5C] mb-1">
                        High-Friction / Unresolved Journeys
                      </p>
                      <div className="space-y-1.5 max-h-36 overflow-y-auto">
                        {(reportSummary?.high_friction_journeys || []).map((f) => (
                          <div
                            key={f.session_id}
                            className="rounded-xl bg-rose-50/70 border border-rose-200 px-2.5 py-1.5 text-[11px] text-rose-900"
                          >
                            <span className="font-mono font-semibold">{f.session_id}</span> •{' '}
                            {f.outcomes} ({f.friction_turns} turns)
                          </div>
                        ))}
                        {(!reportSummary?.high_friction_journeys || reportSummary.high_friction_journeys.length === 0) && (
                          <p className="text-[11px] text-[#7A6591]">No high-friction journeys detected.</p>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Export Audit Trail */}
                  <div className="rounded-2xl bg-white border border-[#E5DFF0] p-4 shadow-xs space-y-2.5">
                    <h3 className="text-xs font-bold text-[#3D1D5C]">Export Audit Trail</h3>
                    <p className="text-[11px] text-[#7A6591]">
                      Session:{' '}
                      <span className="font-mono font-semibold text-[#3D1D5C]">
                        {activeSessionId || 'Start a call first'}
                      </span>
                    </p>
                    <div className="flex gap-2">
                      <a
                        href={
                          activeSessionId
                            ? `${API_BASE}/api/audit/${encodeURIComponent(activeSessionId)}/export?format=json`
                            : undefined
                        }
                        download={activeSessionId ? `audit_${activeSessionId}.json` : undefined}
                        className={`flex-1 text-center rounded-full py-2 text-xs font-semibold transition ${
                          activeSessionId
                            ? 'bg-[#5A2D82] hover:bg-[#49226B] text-white'
                            : 'bg-[#FAF9FC] text-[#8E7AA3] border border-[#E5DFF0] pointer-events-none opacity-50'
                        }`}
                      >
                        Download JSON
                      </a>
                      <a
                        href={
                          activeSessionId
                            ? `${API_BASE}/api/audit/${encodeURIComponent(activeSessionId)}/export?format=csv`
                            : undefined
                        }
                        download={activeSessionId ? `audit_${activeSessionId}.csv` : undefined}
                        className={`flex-1 text-center rounded-full py-2 text-xs font-semibold border transition ${
                          activeSessionId
                            ? 'border-[#5A2D82] text-[#5A2D82] hover:bg-[#EDE7F6]'
                            : 'border-[#E5DFF0] text-[#8E7AA3] pointer-events-none opacity-50'
                        }`}
                      >
                        Download CSV
                      </a>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
