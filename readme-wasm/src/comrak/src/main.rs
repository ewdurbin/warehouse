// SPDX-License-Identifier: Apache-2.0

//! Warehouse always uses readme_renderer's GFM variant, even with MIME parameters.
use comrak::{Options, markdown_to_html, options::AlertStyleType};
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let raw = io::read_to_string(io::stdin().lock())?;
    let mut options = Options::default();
    let ext = &mut options.extension;
    ext.alerts = true;
    ext.autolink = true;
    ext.footnotes = true;
    ext.header_id_prefix = Some("user-content-".to_owned());
    ext.shortcodes = true;
    ext.strikethrough = true;
    ext.table = true;
    ext.tagfilter = true;
    ext.tasklist = true;
    // The HTML is always untrusted. It still needs readme_renderer's Python
    // postprocessing in a second guest and independent host sanitization.
    options.render.r#unsafe = true;
    options.render.alert_style = AlertStyleType::Semantic;
    let html = markdown_to_html(&raw, &options);
    let mut out = io::stdout().lock();
    if html.is_empty() {
        return out.write_all(b"R");
    }
    out.write_all(b"H")?;
    out.write_all(html.as_bytes())
}
