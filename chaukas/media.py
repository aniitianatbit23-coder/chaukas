"""Look at an image, or the metadata of a video, for PROOF of where it came from.

There is no "looks fake" score here, on purpose. Detectors that judge pixels fail on new generators, so this tool only
reports what can be shown: a signed or written statement that AI made the file, or a QR code that takes money. When
there is no such proof it says exactly that. It never says that a file is real.
"""
from __future__ import annotations

import io
import re
from urllib.parse import parse_qs, unquote, urlsplit

from .evidence import Evidence

_AI_SOURCE = re.compile(rb"(?:trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia)")
_AI_TOOLS = re.compile(r"stable[ -]?diffusion|midjourney|dall[- .]?e|firefly|imagen|sora|gemini|comfyui|automatic1111|invokeai|novelai|flux\.1|runway|openai|leonardo\.ai|ideogram|grok", re.I)


def _c2pa(data: bytes, mime: str) -> tuple[str, str] | None:
    """(kind, generator) from a Content Credentials manifest: a signed history of the file."""
    if b"c2pa" not in data:
        return None
    maker, ai = "", bool(_AI_SOURCE.search(data))
    try:
        import json

        import c2pa
        with c2pa.Reader(mime, io.BytesIO(data)) as reader:
            text = reader.json()
        manifest = json.loads(text)
        active = manifest["manifests"][manifest["active_manifest"]]
        info = active.get("claim_generator_info") or [{}]
        maker = info[0].get("name", "") or active.get("claim_generator", "")
        ai = ai or "rainedAlgorithmicMedia" in text
    except Exception:  # library missing, or the credentials are damaged: the marker itself is still a fact
        pass
    return ("ai" if ai else "signed"), maker


def read_qr(image) -> list[str]:
    try:
        import cv2
        import numpy as np
    except ImportError:
        return []
    ok, texts, _, _ = cv2.QRCodeDetector().detectAndDecodeMulti(np.array(image.convert("L")))
    return [t for t in texts if t] if ok else []


def read_text(image) -> str:
    """Words in a screenshot, if Tesseract is installed."""
    try:
        import pytesseract
        return pytesseract.image_to_string(image).strip()
    except Exception:
        return ""


def describe_qr(value: str) -> Evidence:
    if value.lower().startswith("upi:"):
        q = parse_qs(urlsplit(value).query)
        name, vpa, amount = (unquote(q.get(k, [""])[0]) for k in ("pn", "pa", "am"))
        return Evidence("check_media", f"This QR code PAYS {('₹' + amount) if amount else 'money'} to {name or 'someone'} ({vpa}). "
                        "It cannot bring money to you.", "weak", "media:upi_qr", value[:160], "https://npci.org.in/what-we-do/upi/upi-safety-shield")
    return Evidence("check_media", "The image holds a QR code that opens a link.", "info", "media:qr_link", value[:160])


def check_media(data: bytes, mime: str = "image/png") -> tuple[list[Evidence], str]:
    """Return the evidence and any text found inside the picture."""
    out, words = [], ""
    add = lambda finding, level, tag, quote="": out.append(Evidence("check_media", finding, level, tag, quote[:160]))  # noqa: E731
    signed = _c2pa(data, mime)
    if signed and signed[0] == "ai":
        add(f"Signed Content Credentials say AI made or changed this file{f' ({signed[1]})' if signed[1] else ''}.", "info", "media:ai_proof", signed[1])
    elif signed:
        add(f"The file carries Content Credentials{f' from {signed[1]}' if signed[1] else ''} without an AI statement.", "info", "media:signed")
    if mime.startswith("image/"):
        from PIL import Image
        try:
            image = Image.open(io.BytesIO(data))
            image.load()
        except Exception:
            add("The file could not be read as an image.", "info", "media:unreadable")
            return out, words
        notes = " ".join(f"{k} {v}" for k, v in image.info.items() if isinstance(v, str))
        exif = image.getexif()
        software, camera = str(exif.get(305, "")), f"{exif.get(271, '')} {exif.get(272, '')}".strip()
        if not any(e.tag == "media:ai_proof" for e in out):
            tool = _AI_TOOLS.search(software + " " + notes)
            if _AI_SOURCE.search(data):
                add("The file's own metadata says it was made with AI.", "info", "media:ai_proof", "digitalSourceType: trainedAlgorithmicMedia")
            elif tool or ("parameters" in image.info and "Steps:" in str(image.info["parameters"])):
                add("The file's own metadata names an AI image tool.", "info", "media:ai_proof", tool.group() if tool else str(image.info["parameters"])[:100])
        if camera:
            add(f"Metadata names a camera ({camera}). Metadata can be copied, so this is a hint, not proof.", "info", "media:camera", camera)
        out += [describe_qr(v) for v in read_qr(image)]
        words = read_text(image)
    if not any(e.tag in ("media:ai_proof", "media:signed") for e in out):
        add("No proof of origin either way. That is normal, because most apps strip it. It does NOT mean the file is real.", "info", "media:no_proof")
    return out, words
