---
title: เริ่มต้นใช้งาน
lang: th
alt_url: /getting-started
description: คู่มือติดตั้ง สร้างโปรเจกต์ คำสั่ง CLI และเชื่อมต่อ AI Agent ผ่าน MCP
---

# เริ่มต้นใช้งาน

[ดาวน์โหลด Isurus](./download) แล้วเพิ่มไฟล์ปฏิบัติการลงใน `PATH` หรือหากต้องการคอมไพล์จากซอร์สโค้ด ให้ติดตั้ง Rust และ C compiler แล้วรันคำสั่งต่อไปนี้ ซึ่งจะคอมไพล์รีลีส 3.5.0:

```bash
git clone --branch v3.5.0 https://github.com/benthica/isurus.git
cd isurus
cargo test --locked --release
cargo install --locked --path .
```

## สร้างโปรเจกต์ใหม่

สร้างโฟลเดอร์โปรเจกต์พร้อมไฟล์ `isurus.toml` และ `src/main.nc`:

```bash
isurus init my_app
cd my_app
```

ตัวอย่าง `isurus.toml` เริ่มต้น:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.nc"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

เมื่อไม่ได้ระบุชื่อไฟล์ `.nc` ตัว `isurus` จะโหลด `./isurus.toml` อัตโนมัติ (หรือระบุผ่าน `--manifest <path>`):

```bash
isurus check
isurus run
isurus build --release
isurus audit --sarif
isurus fuzz --ai
```

## สรุปคำสั่ง CLI

| คำสั่ง | การทำงาน |
| --- | --- |
| `isurus init [dir]` | สร้างโครงสร้างโปรเจกต์ `isurus.toml` และ `src/main.nc` |
| `isurus check [--ai] [--manifest <isurus.toml>] [--allow <caps>] [--deny <caps>] [<file.nc>]` | ตรวจสอบ Type, Capability และ Policy |
| `isurus run [--release] [--manifest <isurus.toml>] [<file.nc>] [-- <args...>]` | คอมไพล์เป็น ISO C99 native binary แล้วรันทันที |
| `isurus build [--release] [--manifest <isurus.toml>] [<file.nc>] [-o <out>]` | สร้างไฟล์ native binary (`--release` เปิด `-O3 -DNDEBUG`) |
| `isurus audit [--sarif] [--manifest <isurus.toml>] [<file.nc>]` | แสดงสรุปส่วนที่มนุษย์ต้องตรวจสอบ 10% (หรือส่งออก SARIF 2.1.0 JSON) |
| `isurus audit --diff [--ai] <old.nc> <new.nc>` | เปรียบเทียบการเปลี่ยนแปลงของ Capability และ Contract ระหว่างสองเวอร์ชัน |
| `isurus test [--ai] [--manifest <isurus.toml>] [<file.nc>]` | รันยูนิตเทสต์ `test_*` ในตัว |
| `isurus fuzz [--ai] [--iters N] [<file.nc>]` | รัน Fuzzer อัตโนมัติบนฟังก์ชันที่มี Contract เพื่อหา counterexample |
| `isurus lock [--ai] [--manifest <isurus.toml>]` | สร้าง `isurus.lock` และตรวจสอบโควต้า `[dep_caps]` |
| `isurus lsp` | เปิด Language Server (LSP) ผ่าน stdio |
| `isurus fmt [--check \| --stdout] <file.nc>` | จัดรูปแบบโค้ดให้เป็นมาตรฐานเดียว |
| `isurus mcp` | เปิด MCP stdio server (8 เครื่องมือ JSON-RPC 2.0) |

## เชื่อมต่อ AI Agent ผ่าน MCP

```json
{
  "mcpServers": {
    "isurus": {
      "command": "/path/to/isurus",
      "args": ["mcp"]
    }
  }
}
```

เครื่องมือที่เปิดผ่าน `isurus mcp`: `isurus_check`, `isurus_audit`, `isurus_audit_diff`, `isurus_fuzz`, `isurus_test`, `isurus_fmt`, `isurus_emit_c` และ `isurus_run` (ดูแนวทางสำหรับ AI Agent เพิ่มเติมได้ใน [`AGENTS.md`](https://github.com/benthica/isurus/blob/main/AGENTS.md))
