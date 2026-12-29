"""LLDB summary and synthetic children providers v2 for Nomancry C99 runtime types.

Usage inside LLDB:
    command script import tools/debug/nc_lldb.py

Or in ~/.lldbinit:
    command script import /path/to/nc/tools/debug/nc_lldb.py

Security invariant:
    Values of type ``secret[T]`` (C type ``nc_secret_*``) are ALWAYS
    summarized as ``<REDACTED secret[T]>`` with zero synthetic children.

Pure Python 3 formatting helpers are importable standalone without LLDB
installed for unit testing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

try:
    import lldb  # type: ignore
except ImportError:  # pragma: no cover - standalone import outside LLDB
    lldb = None

# Reuse identical formatting core when placed beside nc_gdb.py, or define
# self-contained stdlib helpers so nc_lldb.py also works completely alone.
try:
    from nc_gdb import (
        format_dyn_trait,
        format_map,
        format_option,
        format_result,
        format_secret,
        format_set,
        format_str,
        format_task,
        format_value,
        format_vec,
    )
except ImportError:  # pragma: no cover
    MAX_DISPLAY_ITEMS = 64
    MAX_STR_LEN = 256
    MAX_PREVIEW_ITEMS = 8

    def _to_int(val: Any, default: int = 0) -> int:
        try:
            return int(val)
        except Exception:
            return default

    def _to_hex(val: Any) -> str:
        if isinstance(val, str) and val.startswith(("0x", "0X")):
            return val
        try:
            return hex(int(val))
        except Exception:
            return str(val)

    def _format_rc(fields: Mapping[str, Any]) -> Optional[int]:
        if "rc" in fields:
            return _to_int(fields["rc"])
        hdr = fields.get("hdr")
        if isinstance(hdr, Mapping) and "rc" in hdr:
            return _to_int(hdr["rc"])
        return None

    def format_str(fields: Mapping[str, Any], max_len: int = MAX_STR_LEN) -> Tuple[str, List[Tuple[str, Any]]]:
        raw = fields.get("data", fields.get("ptr", ""))
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        length = _to_int(fields["len"], len(text)) if "len" in fields else len(text)
        rc = _format_rc(fields)
        snippet = text[:max_len]
        escaped = snippet.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        suffix = "..." if len(text) > max_len else ""
        rc_part = f", rc={rc}" if rc is not None else ""
        children: List[Tuple[str, Any]] = [("data", raw), ("len", length)]
        if rc is not None:
            children.append(("rc", rc))
        return f'"{escaped}{suffix}" (len={length}{rc_part})', children

    def format_vec(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
        data = list(fields.get("data", []))
        length = _to_int(fields.get("len", len(data)))
        cap = _to_int(fields.get("cap", length))
        rc = _format_rc(fields)
        preview = [repr(x) if isinstance(x, str) else str(x) for x in data[:MAX_PREVIEW_ITEMS]]
        if len(data) > MAX_PREVIEW_ITEMS:
            preview.append(f"... +{len(data) - MAX_PREVIEW_ITEMS} more")
        rc_prefix = f"rc={rc}, " if rc is not None else ""
        children = [(f"[{i}]", x) for i, x in enumerate(data[:max_items])]
        return f"vec[{rc_prefix}len={length}, cap={cap}] = [{', '.join(preview)}]", children

    def format_option(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
        if bool(fields.get("is_some", False)):
            val = fields.get("value")
            return f"Some({val!r})" if isinstance(val, str) else f"Some({val})", [("value", val)]
        return "None", []

    def format_result(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
        data = fields.get("data") if isinstance(fields.get("data"), Mapping) else fields
        if bool(fields.get("is_ok", False)):
            val = data.get("ok")
            return f"Ok({val!r})" if isinstance(val, str) else f"Ok({val})", [("ok", val)]
        err = data.get("err")
        return f"Err({err!r})" if isinstance(err, str) else f"Err({err})", [("err", err)]

    def format_dyn_trait(type_name: str, fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
        trait = re.sub(r"^(nc_)?dyn_", "", type_name).strip() or "Trait"
        data = _to_hex(fields.get("data", 0))
        vtable = fields.get("vtable", 0)
        if isinstance(vtable, Mapping):
            vt_addr, rc_inc, rc_dec = _to_hex(vtable.get("addr", 0)), _to_hex(vtable.get("rc_inc", 0)), _to_hex(vtable.get("rc_dec", 0))
        else:
            vt_addr, rc_inc, rc_dec = _to_hex(vtable), _to_hex(fields.get("rc_inc", 0)), _to_hex(fields.get("rc_dec", 0))
        return f"dyn {trait} {{ data={data}, vtable={vt_addr}, rc_inc={rc_inc}, rc_dec={rc_dec} }}", [
            ("data", data), ("vtable", vt_addr), ("rc_inc", rc_inc), ("rc_dec", rc_dec)
        ]

    def format_task(fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
        tid = _to_int(fields.get("id", fields.get("task_id", 0)))
        state = str(fields.get("state", fields.get("status", "pending")))
        cancelled = bool(fields.get("cancelled", fields.get("is_cancelled", False)))
        return f"Task(id={tid}, state={state}, cancelled={str(cancelled).lower()})", [
            ("id", tid), ("state", state), ("cancelled", cancelled)
        ]

    def format_map(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
        entries = list(fields.get("entries", []))
        length = _to_int(fields.get("len", len(entries)))
        cap = _to_int(fields.get("cap", length))
        preview = [f"{e['key']!r}: {e['val']!r}" for e in entries[:MAX_PREVIEW_ITEMS] if isinstance(e, Mapping)]
        children: List[Tuple[str, Any]] = []
        for i, e in enumerate(entries[:max_items]):
            if isinstance(e, Mapping):
                children.extend([(f"key[{i}]", e.get("key")), (f"val[{i}]", e.get("val"))])
        return f"Map[len={length}, cap={cap}] = {{{', '.join(preview)}}}", children

    def format_set(fields: Mapping[str, Any], max_items: int = MAX_DISPLAY_ITEMS) -> Tuple[str, List[Tuple[str, Any]]]:
        items = list(fields.get("entries", fields.get("data", [])))
        length = _to_int(fields.get("len", len(items)))
        preview = [repr(x) for x in items[:MAX_PREVIEW_ITEMS]]
        return f"Set[len={length}] = {{{', '.join(preview)}}}", [(f"[{i}]", x) for i, x in enumerate(items[:max_items])]

    def format_secret(type_name: str) -> Tuple[str, List[Tuple[str, Any]]]:
        inner = re.sub(r"^(nc_)?secret_", "", type_name).strip() or "T"
        return f"<REDACTED secret[{inner}]>", []

    def format_value(type_name: str, fields: Mapping[str, Any]) -> Tuple[str, List[Tuple[str, Any]]]:
        low = type_name.strip().lower()
        if low.startswith(("nc_secret_", "isrsecret", "secret[")):
            return format_secret(type_name)
        if low in ("str", "isrstr", "nc_str", "nc_str_t"):
            return format_str(fields)
        if low.startswith(("vec_", "isrvec", "nc_vec_", "vec[")) or low == "vec":
            return format_vec(fields)
        if low.startswith(("option_", "nc_opt_", "isropt", "opt[")) or low == "option":
            return format_option(fields)
        if low.startswith(("result_", "nc_res_", "isrres", "res[")) or low == "result":
            return format_result(fields)
        if low.startswith(("dyn_", "nc_dyn_", "isrdyn", "dyn ")):
            return format_dyn_trait(type_name, fields)
        if low.startswith(("task_", "isrtask", "nc_task_", "task[")) or low == "task":
            return format_task(fields)
        if low.startswith(("map_", "isrmap", "nc_map_", "map[")) or low == "map":
            return format_map(fields)
        if low.startswith(("set_", "isrset", "nc_set_", "set[")) or low == "set":
            return format_set(fields)
        return str(fields), []


# ---------------------------------------------------------------------------
# LLDB Summary & Synthetic Provider Callbacks
# ---------------------------------------------------------------------------

def _valobj_fields(valobj) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if lldb is None or not valobj or not valobj.IsValid():
        return out
    try:
        if valobj.TypeIsPointerType():
            if valobj.GetValueAsUnsigned(0) == 0:
                return out
            valobj = valobj.Dereference()
        for idx in range(valobj.GetNumChildren()):
            child = valobj.GetChildAtIndex(idx)
            if child and child.IsValid():
                name = child.GetName()
                if name:
                    out[name] = child.GetSummary() or child.GetValue()
    except Exception:
        pass
    return out


def nc_str_summary(valobj, _internal_dict) -> str:
    return format_str(_valobj_fields(valobj))[0]


def nc_vec_summary(valobj, _internal_dict) -> str:
    return format_vec(_valobj_fields(valobj))[0]


def nc_opt_summary(valobj, _internal_dict) -> str:
    return format_option(_valobj_fields(valobj))[0]


def nc_res_summary(valobj, _internal_dict) -> str:
    return format_result(_valobj_fields(valobj))[0]


def nc_dyn_summary(valobj, _internal_dict) -> str:
    tname = valobj.GetTypeName() if (lldb and valobj and valobj.IsValid()) else "Trait"
    return format_dyn_trait(tname, _valobj_fields(valobj))[0]


def nc_task_summary(valobj, _internal_dict) -> str:
    return format_task(_valobj_fields(valobj))[0]


def nc_map_summary(valobj, _internal_dict) -> str:
    return format_map(_valobj_fields(valobj))[0]


def nc_set_summary(valobj, _internal_dict) -> str:
    return format_set(_valobj_fields(valobj))[0]


def nc_secret_summary(valobj, _internal_dict) -> str:
    tname = valobj.GetTypeName() if (lldb and valobj and valobj.IsValid()) else "T"
    return format_secret(tname)[0]


class NomancrySecretSyntheticProvider:
    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj

    def num_children(self) -> int:
        return 0

    def get_child_index(self, _name: str) -> int:
        return -1

    def get_child_at_index(self, _index: int):
        return None

    def update(self) -> bool:
        return False


def cmd_nc_rc(debugger, command: str, result, _internal_dict) -> None:
    expr = command.strip()
    if not expr:
        result.PutCString("Usage: nc-rc <expr>\n")
        return
    frame = debugger.GetSelectedTarget().GetProcess().GetSelectedThread().GetSelectedFrame()
    val = frame.EvaluateExpression(expr)
    fields = _valobj_fields(val)
    rc = fields.get("rc")
    result.PutCString(f"{expr}: rc={rc}\n" if rc is not None else f"{expr}: no rc header\n")


def cmd_nc_bt(debugger, _command: str, result, _internal_dict) -> None:
    thread = debugger.GetSelectedTarget().GetProcess().GetSelectedThread()
    for i in range(thread.GetNumFrames()):
        frame = thread.GetFrameAtIndex(i)
        line_entry = frame.GetLineEntry()
        fname = frame.GetFunctionName() or "<unknown>"
        loc = f"{line_entry.GetFileSpec().GetFilename()}:{line_entry.GetLine()}" if line_entry.IsValid() else "??"
        result.PutCString(f"#{i} {fname} at {loc}\n")


def __lldb_init_module(debugger, _internal_dict) -> None:
    mod = __name__
    commands = [
        f'type summary add --no-value -F {mod}.nc_secret_summary -x "^(nc_)?secret_.*$" -w nc',
        f'type synthetic add -l {mod}.NomancrySecretSyntheticProvider -x "^(nc_)?secret_.*$" -w nc',
        f'type summary add -F {mod}.nc_str_summary -x "^(nc_str(_t)?|IsrStr)$" -w nc',
        f'type summary add -F {mod}.nc_vec_summary -x "^(nc_vec_|Vec_|IsrVec).*$" -w nc',
        f'type summary add -F {mod}.nc_opt_summary -x "^(nc_opt_|Option_).*$" -w nc',
        f'type summary add -F {mod}.nc_res_summary -x "^(nc_res_|Result_).*$" -w nc',
        f'type summary add -F {mod}.nc_dyn_summary -x "^(nc_)?dyn_.*$" -w nc',
        f'type summary add -F {mod}.nc_task_summary -x "^(nc_task_|Task_|IsrTask).*$" -w nc',
        f'type summary add -F {mod}.nc_map_summary -x "^(nc_map_|Map_).*$" -w nc',
        f'type summary add -F {mod}.nc_set_summary -x "^(nc_set_|Set_).*$" -w nc',
        f'command script add -f {mod}.cmd_nc_rc nc-rc',
        f'command script add -f {mod}.cmd_nc_bt nc-bt',
        "type category enable nc",
    ]
    for cmd in commands:
        debugger.HandleCommand(cmd)
