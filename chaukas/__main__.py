"""python -m chaukas "message text"  |  python -m chaukas --file mail.eml | picture.png  [--gemini] [--complaint]"""
import argparse
import mimetypes
from pathlib import Path

from .agent import Agent, Case
from .playbook import complaint_draft


def case_from_file(path: Path) -> Case:
    data, kind = path.read_bytes(), mimetypes.guess_type(path.name)[0] or ""
    if path.suffix.lower() == ".eml":
        return Case(email=data)
    if kind.startswith(("image/", "video/", "audio/")):
        return Case(media=data, media_type=kind)
    return Case(text=data.decode("utf-8", "replace"))


def main():
    p = argparse.ArgumentParser(prog="chaukas", description=__doc__)
    p.add_argument("text", nargs="?", default="")
    p.add_argument("--file", type=Path)
    p.add_argument("--gemini", action="store_true", help="add a language model (needs GEMINI_API_KEY)")
    p.add_argument("--complaint", action="store_true", help="also print a draft complaint")
    a = p.parse_args()
    if not a.text and not a.file:
        p.error("give a message or --file")
    advisor = None
    if a.gemini:
        from .llm import gemini
        advisor = gemini()
    report = Agent(advisor, on_step=lambda s: print(f"> {s.tool} [{s.target}] {s.why}\n" + "".join(f"    {e.level:6} {e.finding}\n" for e in s.found))) \
        .investigate(case_from_file(a.file) if a.file else Case(text=a.text))
    print(f"\n{report.verdict.label}\n{report.explanation}\n")
    print("\n".join(f"{i}. {s}" for i, s in enumerate(report.next_steps, 1)))
    if a.complaint:
        print("\n" + complaint_draft(report))


if __name__ == "__main__":
    main()
