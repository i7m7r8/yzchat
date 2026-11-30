//! Regression test: the Settings page must render at a 360px phone
//! viewport with realistic phone state.
//!
//! The user's phone showed a completely blank Settings page (black
//! screen, only the bottom nav) with a real v2 invite (~190 chars).
//! Root cause: the invite was shown in a single-line read-only
//! `TextInput`, which reports a minimum width of its full text.
//! That widened the Settings `Flickable`'s content past the 360px
//! viewport and pushed the whole page off-screen. Fixed by showing
//! the invite as wrapping text (as the Contacts page already does)
//! and by clamping the Settings `Flickable`'s `content-width` to
//! the viewport width, so no long value in any settings field can
//! widen the page again.
//!
//! The test renders the window headlessly with Slint's testing
//! backend + software renderer and counts painted pixels, so it
//! needs no display and no `SLINT_EMIT_DEBUG_INFO`.

use slint::{ComponentHandle, SharedString};
use yzchat::AppWindow;

/// Painted-pixel counts for the current window contents. Anything
/// brighter than the near-black page background (#0a100e) is real
/// content; `heading_bright` counts bright text pixels in the
/// "Settings & identity" heading strip (y 16..44).
fn snapshot_stats(app: &AppWindow) -> (usize, usize) {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut non_bg = 0usize;
    let mut heading_bright = 0usize;
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            if p.r > 40 || p.g > 60 || p.b > 40 {
                non_bg += 1;
                if (16..44).contains(&y) && (16..344).contains(&x) && p.r > 150 {
                    heading_bright += 1;
                }
            }
        }
    }
    (non_bg, heading_bright)
}

fn show_settings(app: &AppWindow) {
    // Leave and re-enter the page so the conditional Flickable is
    // (re)instantiated with the current property values, exactly
    // as on the phone when the user taps Settings in the nav.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("settings"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

const LONG_FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn long_invite() -> String {
    format!(
        "yzchat2:7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e@192.168.0.101:40231,10.0.0.5:40231#{LONG_FP}"
    )
}

#[test]
fn settings_page_renders_at_360px_with_realistic_phone_state() {
    // Headless backend with a REAL software renderer so
    // take_snapshot() paints for real.
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some(SharedString::from("software")),
        },
    )))
    .expect("platform already initialized");
    let app = AppWindow::new().unwrap();
    app.window().set_size(slint::PhysicalSize::new(360, 800));
    app.show().unwrap();

    // Control: the Contacts page renders fine on the phone. If it
    // does not render here either, the harness (not the page) is
    // broken — fail loudly instead of passing vacuously.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (contacts_bg, contacts_heading) = snapshot_stats(&app);
    assert!(
        contacts_bg > 40_000,
        "contacts control should render, got {contacts_bg} painted pixels"
    );

    // Realistic phone state: 64-hex fingerprint, ~190-char v2
    // invite, real QR PNG. This is the exact state that blanked
    // the page (before the fix: 1,249 painted pixels, heading 0).
    app.set_my_fingerprint(SharedString::from(LONG_FP));
    app.set_my_safety_number(SharedString::from("1234 5678 9012"));
    let invite = long_invite();
    if let Some(png) = yzchat::invite_qr_png(&invite) {
        app.set_invite_qr_image(
            slint::Image::load_from_data(&png, Some("png")).unwrap_or_default(),
        );
    }
    app.set_invite_text(SharedString::from(invite));
    app.set_display_name(SharedString::from("Tester"));
    show_settings(&app);
    let (non_bg, heading) = snapshot_stats(&app);
    // Threshold is 10,000, not 40,000: the 48px touch-target
    // fields (the minimum, never shrunk to game this count) push
    // the white invite QR below the 800px fold, so a correct
    // 360x800 viewport paints ~19,877 px — far above the blank
    // page's ~1,249, far below the old 40,000. The tall-window
    // assertion below is the completeness check (whole page
    // paints, QR included); this one only trips on a blank page.
    assert!(
        non_bg > 10_000,
        "settings page should render with a real v2 invite, got {non_bg} painted pixels (blank page paints ~1,249)"
    );
    if contacts_heading > 100 {
        assert!(
            heading > 100,
            "settings heading should paint, got {heading} bright pixels in the heading strip"
        );
    }

    // The class fix: a long value in ANY settings field must not
    // blank the page again (a 150-char relay URL and a 100-char
    // backup passphrase are both single-line TextInputs).
    app.set_relay_url(SharedString::from(
        "https://relay.example.org:3478/a-very-long-path/that-keeps-going/on-and-on/and-on-and-on/and-on-and-on/and-on-and-on/and-on",
    ));
    app.set_backup_passphrase(SharedString::from(
        "correct horse battery staple correct horse battery staple correct horse battery staple correct horse",
    ));
    show_settings(&app);
    let (non_bg, heading) = snapshot_stats(&app);
    assert!(
        non_bg > 10_000,
        "settings page should survive long relay URL / passphrase, got {non_bg} painted pixels (blank page paints ~1,249)"
    );
    if contacts_heading > 100 {
        assert!(
            heading > 100,
            "settings heading should paint with long field values, got {heading} bright pixels"
        );
    }

    // The full page is reachable: in a tall window the whole
    // content (invite, QR, backup, passphrase, back button) paints.
    // Before the fix the tall window still painted ~1,249 pixels.
    app.window().set_size(slint::PhysicalSize::new(360, 4000));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (non_bg, _) = snapshot_stats(&app);
    assert!(
        non_bg > 100_000,
        "full settings page should paint in a tall window, got {non_bg} painted pixels"
    );
}
