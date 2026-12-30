---
title: ดาวน์โหลด
lang: th
alt_url: /download
description: ดาวน์โหลด Nomancry สำหรับ Windows, macOS และ Linux หรือคอมไพล์จากซอร์สด้วย Cargo
---

# ดาวน์โหลด Nomancry

[ดาวน์โหลดเวอร์ชันล่าสุดจาก GitHub Releases](https://github.com/nomancry-inprod/nomancry/releases/latest) หรือ [ทดลองใช้งานบนเบราว์เซอร์ผ่าน Playground](./playground) โดยเลือกไฟล์ให้ตรงกับระบบปฏิบัติการของคุณในหัวข้อ **Assets**

| ระบบปฏิบัติการ | ไฟล์ดาวน์โหลด |
| --- | --- |
| Windows x64 | `nc-windows-x86_64.zip` |
| macOS Apple Silicon (M1-M4) | `nc-macos-arm64.tar.gz` |
| macOS Intel | `nc-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `nc-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `nc-linux-arm64.tar.gz` |

ตรวจสอบค่าแฮช SHA-256 ของไฟล์เทียบกับไฟล์ **SHA256SUMS** ได้ด้วยคำสั่ง `Get-FileHash` (PowerShell บน Windows), `shasum -a 256` (macOS) หรือ `sha256sum` (Linux)

แตกไฟล์แล้วเพิ่มโฟลเดอร์ที่มี `nc` (หรือ `nc.exe`) ลงใน `PATH` จากนั้นเปิดเทอร์มินัลใหม่แล้วทดลองรัน:

```sh
nc --version
nc check hello.nc
nc run hello.nc
```

**การคอมไพล์เป็น Native Binary** ต้องมี C compiler ติดตั้งในเครื่อง, เช่น GCC หรือ Clang บน Linux, Xcode Command Line Tools บน macOS และ Clang, GCC, MSVC หรือ Zig (`zig cc`) บน Windows สามารถกำหนดตัวแปร `CC` เพื่อเลือกคอมไพเลอร์ได้ โดย C runtime (`nc_rt.h`) ฝังมากับตัว `nc` เรียบร้อยแล้ว

## ตัวติดตั้งบรรทัดเดียว

สคริปต์จาก [`nomancry-inprod/setup-nc`](https://github.com/nomancry-inprod/setup-nc) จะติดตั้งรีลีสล่าสุด (ขณะที่เขียนคือ 4.0.0) และตรวจไฟล์ที่ดาวน์โหลดกับค่าแฮช SHA-256 ที่เผยแพร่ไว้

macOS และ Linux (ติดตั้งลง `~/.local/bin` หากยังไม่อยู่ใน PATH ให้เพิ่มเอง):

```sh
curl -fsSL https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.sh | sh
```

Windows x64 รันใน PowerShell (ติดตั้งลง `%LOCALAPPDATA%\Programs\nc` และเพิ่มลงใน PATH ของผู้ใช้):

```powershell
irm https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.ps1 | iex
```

## คอมไพล์จากซอร์สด้วย Cargo

Nomancry ยังไม่ได้เผยแพร่บน crates.io เมื่อติดตั้ง Rust และ Git แล้ว ให้คอมไพล์แท็ก 4.0.0 จาก GitHub:

```sh
cargo install --locked --git https://github.com/nomancry-inprod/nomancry --tag v4.0.0 nc
```

## GitHub Actions

ให้ปักหมุด action ไว้ที่คอมมิตนี้ เพราะแท็ก `v1` เป็นรุ่นเก่าและติดตั้ง 4.0.0 ไม่ได้

```yaml
- uses: nomancry-inprod/setup-nc@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef
  with:
    version: v4.0.0
```

## Homebrew และ Scoop

[Homebrew tap](https://github.com/nomancry-inprod/homebrew-tap) ใช้ได้บน macOS และ Linux:

```sh
brew install nomancry-inprod/tap/nc
```

[Scoop bucket](https://github.com/nomancry-inprod/scoop-bucket) ใช้ได้บน Windows x64:

```powershell
scoop bucket add nomancry-inprod https://github.com/nomancry-inprod/scoop-bucket
scoop install nc
```

ทั้งสองวิธีไม่ได้ติดตั้ง C compiler ให้

## WinGet สำหรับ Windows x64

บน Windows ที่มี WinGet 1.28.0 ขึ้นไป:

```powershell
winget install NomancryLang.Nomancry
```

คำสั่ง `nc` จะถูกเพิ่มลงใน PATH แบบ portable alias ไฟล์ manifest อยู่ที่ `packaging/winget/` และผ่านการตรวจสอบใน CI แล้ว

## Visual Studio Code

ติดตั้งส่วนขยาย **Nomancry Language** (`Bitx.nc`) จาก [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Bitx.nc) หรือ [Open VSX](https://open-vsx.org/extension/Bitx/nc) หรือรันคำสั่ง:

```sh
code --install-extension Bitx.nc
```

อีกทางเลือกคือดาวน์โหลด [ไฟล์ VSIX ของส่วนขยาย Nomancry](https://github.com/nomancry-inprod/nomancry/releases/download/v4.0.0/nc-lang-4.0.0.vsix) และตรวจสอบกับ [ค่า SHA-256 ของ VSIX](https://github.com/nomancry-inprod/nomancry/releases/download/v4.0.0/nc-lang-4.0.0.vsix.sha256) จากนั้นรัน `code --install-extension nc-lang-4.0.0.vsix` หรือเลือก **Extensions → Install from VSIX** ใน VS Code

เปิดไฟล์ `.nc` เพื่อใช้การเน้นสีและโค้ดตัวอย่าง หากต้องการตรวจข้อผิดพลาด ดูข้อมูลเมื่อวางเมาส์ กด F12 จัดรูปแบบ หรือใช้ Quick Fix แก้ไขข้อเสนอแนะแบบคลิกเดียว ให้ติดตั้งคอมไพเลอร์แยกด้วย ในพื้นที่ทำงานที่เชื่อถือได้ หาก Nomancry อยู่นอก PATH ให้ตั้ง `nc.executablePath` เป็นพาธเต็มไปยังไฟล์โปรแกรม แล้วเลือก **Nomancry: Restart Language Server** จากนั้นลอง **Nomancry: Check Current File**, **Nomancry: Audit Current File** หรือเลือกข้อเสนอแนะจากเมนูหลอดไฟ

[สร้างโปรเจกต์แรกของคุณ →](./getting-started)
