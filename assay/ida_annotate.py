"""Write emulator evidence into the IDB as comments.

This is the only path that modifies an IDB. It writes comments only: bytes, names and
types stay untouched, and an address that already carries a comment is reported instead
of being overwritten unless the caller asks for it.
"""

import ida_bytes
import ida_segment

from .case import number


MAX_ANNOTATIONS = 64
MAX_TEXT = 256


def annotate(items, *, overwrite: bool = False) -> dict:
    """Set one comment per item and report what was written and what was skipped."""
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ANNOTATIONS:
        raise ValueError(f"一次最多写入 {MAX_ANNOTATIONS} 条注释。")
    applied, skipped = [], []
    for index, item in enumerate(items, 1):
        try:
            if not isinstance(item, dict) or item.keys() != {"address", "text"}:
                raise ValueError("每条注释需要地址和文本。")
            address = number(item["address"])
            text = item["text"]
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
                raise ValueError(f"注释文本须为 1 至 {MAX_TEXT} 个字符。")
        except (TypeError, ValueError) as error:
            raise ValueError(f"第 {index} 条注释。{error}") from error
        if ida_segment.getseg(address) is None:
            skipped.append({"address": hex(address), "reason": "not_in_idb"})
            continue
        existing = ida_bytes.get_cmt(address, False)
        if existing and not overwrite:
            skipped.append({"address": hex(address), "reason": "existing_comment", "existing": existing})
            continue
        ida_bytes.set_cmt(address, text, False)
        applied.append({"address": hex(address), "text": text})
    return {"applied": applied, "skipped": skipped}
