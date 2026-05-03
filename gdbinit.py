import atexit
import os
import shlex
import shutil
import subprocess
import tempfile

import gdb
import pwndbg
from pwndbg.commands.context import contextoutput


PANE_FORMAT = "#{pane_id}:#{pane_tty}"
PANE_PATH_FORMAT = "#{pane_id}:#{pane_tty}:#{pane_current_path}"
EXP_DEBUG_FLAGS = {"GDB", "DEBUG"}

LAYOUT = {
  # Whole window split: left context/main column + right context/exploit column.
  "right_column": 42,

  # Left column absolute heights. Sum must be 100.
  "left": {
    "disasm": 50,
    "backtrace": 5,
    "main": 45,
  },

  # Right column absolute heights. Sum must be 100.
  "right": {
    "regs": 30,
    "stack": 35,
    "exp": 35,
  },

  # Fallback is used when no python exploit/debug pane is found.
  "fallback": {
    "right_column": 42,
    "left": {
      "disasm": 55,
      "backtrace": 10,
      "main": 35,
    },
    "right": {
      "regs": 45,
      "stack": 37,
      "ipython": 18,
    },
  },
}

PWNDBG_SETTINGS = {
  "context_sections": "regs disasm stack backtrace",
  "context_disasm_lines": 25,
  "context_stack_lines": 20,
}

IPYTHON_INIT = """\
import sys

try:
    from pwn import *
except Exception as error:
    print(f"[pwnmux] failed to import pwntools: {error}")
else:
    binary = sys.argv[1] if len(sys.argv) > 1 else None
    if binary:
        try:
            exe = ELF(binary)
            context.binary = exe
            rop = ROP(exe)
            print(f"[pwnmux] loaded: {binary}")
            print("[pwnmux] available: binary, exe, context, rop")
        except Exception as error:
            print(f"[pwnmux] failed to load {binary!r}: {error}")
"""


def validate_layout():
  for name, layout in (
    ("left", LAYOUT["left"]),
    ("right", LAYOUT["right"]),
    ("fallback.left", LAYOUT["fallback"]["left"]),
    ("fallback.right", LAYOUT["fallback"]["right"]),
  ):
    total = sum(layout.values())
    if total != 100:
      raise ValueError(f"LAYOUT[{name!r}] must sum to 100, got {total}")


def tmux(args):
  return subprocess.check_output(["tmux", *args], text=True).strip()


def split_pane(target, direction, size, command="cat -"):
  pane = tmux([
    "split-window",
    direction,
    "-t", target,
    "-l", size,
    "-P", "-F", PANE_FORMAT,
    "-d", command,
  ])
  return pane.split(":", 1)


def split_percent(part, total=100):
  return f"{round(part * 100 / total)}%"


def resize_pane_width(pane, percent):
  window_width = int(tmux(["display-message", "-p", "-t", pane, "#{window_width}"]))
  max_width = max(20, window_width - 20)
  width = min(max(30, int(window_width * percent / 100)), max_width)
  tmux(["resize-pane", "-t", pane, "-x", str(width)])


def current_binary():
  try:
    binary = gdb.current_progspace().executable_filename
    if binary:
      return binary
  except Exception:
    pass

  try:
    return gdb.objfiles()[0].filename
  except Exception:
    return None


def ipython_command(binary):
  init_path = os.path.join(tempfile.gettempdir(), "pwnmux_ipython_init.py")
  with open(init_path, "w", encoding="utf-8") as init_file:
    init_file.write(IPYTHON_INIT)

  ipython = shutil.which("ipython") or shutil.which("ipython3") or "ipython"
  python_command = shlex.quote(ipython)
  if binary:
    python_command += f" -i {shlex.quote(init_path)} {shlex.quote(binary)}"

  return f"exec {python_command} || exec python3"


def pane_cmdline(tty):
  try:
    tty_name = tty[5:] if tty.startswith("/dev/") else tty
    return subprocess.check_output(
      ["ps", "-t", tty_name, "-o", "args="],
      stderr=subprocess.DEVNULL,
      text=True,
    )
  except subprocess.CalledProcessError:
    return ""


def pane_has_exp_process(tty):
  cmdline = pane_cmdline(tty)

  for line in cmdline.splitlines():
    parts = line.split()
    if not parts:
      continue

    exe = os.path.basename(parts[0])
    if not exe.startswith("python"):
      continue

    has_python_script = any(arg.endswith(".py") for arg in parts[1:])
    has_debug_flag = any(arg in EXP_DEBUG_FLAGS for arg in parts[1:])

    if has_python_script and has_debug_flag:
      return True

  return False


def find_exp_pane(current_pane):
  for pane in tmux(["list-panes", "-F", PANE_PATH_FORMAT]).splitlines():
    pane_id, tty, _cwd = pane.split(":", 2)
    if pane_id != current_pane and pane_has_exp_process(tty):
      return pane_id

  return None


def split_left_column(exp_pane, layout):
  main = split_pane(exp_pane, "-v", split_percent(layout["main"]))

  remaining = layout["disasm"] + layout["backtrace"]
  backtrace = split_pane(
    exp_pane,
    "-v",
    split_percent(layout["backtrace"], remaining),
  )

  return {
    "main_placeholder": main,
    "backtrace": backtrace,
  }


def split_right_column(gdb_pane, layout, with_exp, ipython_cmd=None):
  panes = {}

  if with_exp:
    exp_placeholder = split_pane(
      gdb_pane,
      "-v",
      split_percent(layout["exp"]),
    )
    panes["exp_placeholder"] = exp_placeholder

    remaining = layout["regs"] + layout["stack"]
    panes["stack"] = split_pane(
      gdb_pane,
      "-v",
      split_percent(layout["stack"], remaining),
    )
  else:
    panes["ipython"] = split_pane(
      gdb_pane,
      "-v",
      split_percent(layout["ipython"]),
      ipython_cmd or "ipython",
    )

    remaining = layout["regs"] + layout["stack"]
    panes["stack"] = split_pane(
      gdb_pane,
      "-v",
      split_percent(layout["stack"], remaining),
    )

  return panes


def build_exp_layout(gdb_pane, exp_pane):
  panes = {}

  tmux(["select-layout", "even-horizontal"])
  top_left = tmux(["display-message", "-p", "-t", "{top-left}", "#{pane_id}"])
  if exp_pane != top_left:
    tmux(["swap-pane", "-s", exp_pane, "-t", "{top-left}"])

  resize_pane_width(gdb_pane, LAYOUT["right_column"])

  left = split_left_column(exp_pane, LAYOUT["left"])
  right = split_right_column(gdb_pane, LAYOUT["right"], with_exp=True)

  tmux(["swap-pane", "-s", exp_pane, "-t", right["exp_placeholder"][0]])
  panes["disasm"] = right["exp_placeholder"]

  tmux(["swap-pane", "-s", gdb_pane, "-t", left["main_placeholder"][0]])
  panes["regs"] = left["main_placeholder"]

  panes["backtrace"] = left["backtrace"]
  panes["stack"] = right["stack"]

  tmux(["select-pane", "-t", gdb_pane])
  return panes


def build_fallback_layout(gdb_pane):
  layout = LAYOUT["fallback"]
  panes = {}

  panes["regs"] = split_pane(gdb_pane, "-h", f'{layout["right_column"]}%')
  right = split_right_column(
    panes["regs"][0],
    layout["right"],
    with_exp=False,
    ipython_cmd=ipython_command(None),
  )

  panes["disasm"] = split_pane(
    gdb_pane,
    "-vb",
    split_percent(layout["left"]["disasm"] + layout["left"]["backtrace"]),
  )

  remaining = layout["left"]["disasm"] + layout["left"]["backtrace"]
  panes["backtrace"] = split_pane(
    panes["disasm"][0],
    "-v",
    split_percent(layout["left"]["backtrace"], remaining),
  )

  panes["stack"] = right["stack"]
  panes["ipython"] = right["ipython"]

  tmux(["select-pane", "-t", gdb_pane])
  return panes


def refresh_ipython_binary(panes):
  binary = current_binary()
  ipython = panes.get("ipython")
  if not binary or not ipython:
    return

  tmux([
    "send-keys",
    "-t", ipython[0],
    f"%run -i /tmp/pwnmux_ipython_init.py {shlex.quote(binary)}",
    "Enter",
  ])


def setup_context_outputs(panes):
  for section in ("disasm", "backtrace", "regs", "stack"):
    contextoutput(section, panes[section][1], True, "top", False)

  contextoutput("legend", panes["stack"][1], True)
  contextoutput("expressions", panes["regs"][1], True, "top", False)


def configure_pwndbg():
  pwndbg.config.context_sections.value = PWNDBG_SETTINGS["context_sections"]
  pwndbg.config.context_disasm_lines.value = PWNDBG_SETTINGS["context_disasm_lines"]
  pwndbg.config.context_stack_lines.value = PWNDBG_SETTINGS["context_stack_lines"]

  pwndbg.config.backtrace_prefix_color.value = "red,bold"
  pwndbg.config.backtrace_address_color.value = "gray"
  pwndbg.config.backtrace_symbol_color.value = "red"
  pwndbg.config.backtrace_frame_label_color.value = "green"


def refresh_context_after_stop(event):
  try:
    import pwndbg.gdblib.prompt

    pwndbg.commands.context.selected_history_index = None
    pwndbg.gdblib.prompt.context_shown = False
  except Exception:
    pass


def refresh_ipython_after_new_objfile(event):
  try:
    refresh_ipython_binary(panes)
  except Exception:
    pass


def setup_refresh_hooks():
  try:
    gdb.events.stop.disconnect(refresh_context_after_stop)
  except Exception:
    pass
  gdb.events.stop.connect(refresh_context_after_stop)

  try:
    gdb.events.new_objfile.disconnect(refresh_ipython_after_new_objfile)
  except Exception:
    pass
  gdb.events.new_objfile.connect(refresh_ipython_after_new_objfile)


def cleanup_panes(panes):
  for pane in panes.values():
    try:
      tmux(["kill-pane", "-t", pane[0]])
    except subprocess.CalledProcessError:
      pass


def main():
  global panes

  if "TMUX" not in os.environ:
    print("pwnmux: tmux is not available, skipping layout setup")
    return

  validate_layout()

  gdb_pane = tmux(["display-message", "-p", "#{pane_id}"])
  exp_pane = find_exp_pane(gdb_pane)
  panes = build_exp_layout(gdb_pane, exp_pane) if exp_pane else build_fallback_layout(gdb_pane)

  setup_context_outputs(panes)
  configure_pwndbg()
  setup_refresh_hooks()
  refresh_ipython_binary(panes)

  atexit.register(cleanup_panes, panes)


try:
  main()
except Exception as error:
  print(f"pwnmux: failed to create tmux layout: {error}")
