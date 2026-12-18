# SPDX-License-Identifier: Apache-2.0

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from warehouse import readme
from warehouse.readme import _renderer, _sandbox


@pytest.fixture
def runtime():
    return _sandbox._runtime()


def test_fresh_instance():
    assert "<em>one</em>" in readme.render(
        ".. role:: pypiprobe(emphasis)\n\n:pypiprobe:`one`"
    )
    assert readme.render(":pypiprobe:`two`", use_fallback=False) is None


def test_inherited_runtime_is_not_a_guest_error(monkeypatch, runtime):
    monkeypatch.setattr(runtime, "pid", runtime.pid + 1)
    with pytest.raises(readme.RenderError, match="after fork"):
        readme.render("input")


@pytest.mark.parametrize("code", [0, 1])
def test_guest_exits_without_response(monkeypatch, runtime, code):
    guest = runtime.wt.Module(
        runtime.engine,
        f"""
        (module
          (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
          (memory (export "memory") 1)
          (func (export "_start") (call $exit (i32.const {code}))))
        """,
    )
    monkeypatch.setitem(runtime.modules, "python", guest)
    with pytest.raises(readme.RenderError) as excinfo:
        readme.render("input")
    assert type(excinfo.value) is readme.RenderError
    if code:
        assert excinfo.value.reason == "exit"
        assert isinstance(excinfo.value.__cause__, runtime.wt.ExitTrap)
        assert excinfo.value.__cause__.code == code
    else:
        assert excinfo.value.reason == "invalid-response"
        assert str(excinfo.value) == "Invalid README response"


def test_output_limit(monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(_renderer, "_OUTPUT_LIMIT", 8)
        with pytest.raises(readme.RenderLimitError):
            readme.render("x" * 100, "text/plain")
    assert readme.render("ok", "text/plain") == "<pre>ok</pre>"


@pytest.mark.parametrize("timeout", [0, 0.005])
def test_timeout_then_recover(monkeypatch, timeout):
    readme.render("warm")
    with monkeypatch.context() as m:
        m.setattr(_renderer, "_TIMEOUT", timeout)
        with pytest.raises(readme.RenderLimitError, match="time limit"):
            readme.render("**many** words\n\n" * 5000)
    assert readme.render("ok") == "<p>ok</p>\n"


def test_markdown_stages_share_deadline(mocker):
    # The budget is exhausted after Comrak and before Python starts.
    mocker.patch.object(_sandbox, "monotonic", side_effect=[0, 0, _renderer._TIMEOUT])
    with pytest.raises(readme.RenderLimitError, match="time limit"):
        readme.render("**bold**", "text/markdown")


def test_unexpected_trap_is_not_a_render_limit(monkeypatch, runtime):
    broken = runtime.wt.Module(
        runtime.engine, '(module (func (export "_start") unreachable))'
    )
    monkeypatch.setitem(runtime.modules, "python", broken)
    with pytest.raises(readme.RenderError) as excinfo:
        readme.render("input")

    assert not isinstance(excinfo.value, readme.RenderLimitError)
    assert excinfo.value.reason == "trap"
    assert isinstance(excinfo.value.__cause__, runtime.wt.Trap)
    assert excinfo.value.__cause__.trap_code == runtime.wt.TrapCode.UNREACHABLE


def test_concurrent_renders():
    ready = Barrier(2)

    def render(value):
        ready.wait(timeout=5)
        return readme.render(value, "text/markdown")

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(render, ["one", "two"]))
    assert results == ["<p>one</p>\n", "<p>two</p>\n"]


def test_wasi_capabilities(monkeypatch, runtime):
    # Docutils can reject an include directive even if the sandbox exposes
    # host files. Replace the parser with a tiny WebAssembly guest that calls
    # WASI directly under the same configuration as a real render.
    # Give the host an environment variable even when CI starts with none.
    monkeypatch.setenv("README_TEST_CANARY", "host-only")
    probe = runtime.wt.Module(
        runtime.engine,
        r"""
        (module
          (import "wasi_snapshot_preview1" "environ_sizes_get"
            (func $env (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_fdstat_get"
            (func $stat (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write"
            (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          ;; At offset 64, fd_write expects a little-endian pointer (0x48,
          ;; offset 72) and length (3). The host strips the success byte
          ;; "H" from the response and returns "ok".
          (data (i32.const 64) "\48\00\00\00\03\00\00\00Hok")
          (func (export "_start")
            ;; Trap if the query fails or the variable count at offset 0
            ;; is nonzero. The guest should see an empty environment.
            (if (call $env (i32.const 0) (i32.const 4)) (then unreachable))
            (if (i32.load (i32.const 0)) (then unreachable))
            ;; Wasmtime assigns the first preopened directory fd 3, after
            ;; stdin, stdout and stderr. Trap if querying that fd succeeds.
            (if (i32.eqz (call $stat (i32.const 3) (i32.const 8))) (then unreachable))
            ;; Only a guest that passed both checks writes "Hok" to stdout.
            (drop (call $write (i32.const 1) (i32.const 64)
                               (i32.const 1) (i32.const 32)))))
        """,
    )
    monkeypatch.setitem(runtime.modules, "python", probe)
    assert readme.render("input") == "ok"
