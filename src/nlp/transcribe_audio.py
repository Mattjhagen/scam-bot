import logging
from pathlib import Path
from typing import Optional

from faster_whisper import WhisperModel

from ..config import settings

logger = logging.getLogger("scambot.stt")

_model: Optional[WhisperModel] = None


def _get_model() -> WhisperModel:
    global _model
    if _model is None:
        _model = WhisperModel("tiny", device="cpu", compute_type="int8")
    return _model


def _transcribe_local(file_path: str) -> str:
    model = _get_model()
    if not Path(file_path).exists():
        return ""
    segments, _ = model.transcribe(file_path, beam_size=1, best_of=1)
    return " ".join(seg.text for seg in segments).strip()


def _transcribe_openai(file_path: str) -> str:
    """Hosted speech-to-text through the OpenAI audio API (uses OPENAI_API_KEY)."""
    from openai import OpenAI

    if not Path(file_path).exists():
        return ""
    client = OpenAI(base_url=settings.OPENAI_BASE_URL, api_key=settings.OPENAI_API_KEY)
    with open(file_path, "rb") as audio_file:
        response = client.audio.transcriptions.create(
            model=settings.OPENAI_TRANSCRIBE_MODEL,
            file=audio_file,
        )
    return (getattr(response, "text", "") or "").strip()


def transcribe_audio(file_path: str) -> str:
    """Transcribe audio with the configured STT provider (local faster-whisper or hosted OpenAI)."""
    provider = (getattr(settings, "STT_PROVIDER", "local") or "local").lower()
    if provider in ("openai", "whisper_api", "api") and settings.OPENAI_API_KEY:
        try:
            return _transcribe_openai(file_path)
        except Exception as exc:
            logger.warning("[STT] OpenAI transcription failed, falling back to local Whisper: %s", exc)
    return _transcribe_local(file_path)


async def transcribe_audio_async(file_path: str) -> str:
    return transcribe_audio(file_path)
