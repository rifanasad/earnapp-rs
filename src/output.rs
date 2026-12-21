//! Penulisan stdout yang tahan terhadap konsumen yang menutup pipe lebih awal.
//!
//! `println!` mem-panic saat stdout mengembalikan `EPIPE` (mis. `earnappd
//! run --dry-run | head`). Helper ini menulis tanpa panic agar
//! CLI selesai dengan kode keluar normal; error tulis lain juga diabaikan karena
//! output sudah tidak dapat disampaikan.

use std::fmt;
use std::io::{self, Write};

/// Tulis satu baris ke stdout; abaikan kegagalan tulis (termasuk broken pipe).
pub fn line(args: fmt::Arguments<'_>) {
    let mut stdout = io::stdout().lock();
    let _ = stdout
        .write_fmt(args)
        .and_then(|()| stdout.write_all(b"\n"));
}
