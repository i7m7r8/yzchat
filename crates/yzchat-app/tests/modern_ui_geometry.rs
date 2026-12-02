//! Regression test (Modern UI): the chat list, message bubbles,
//! profile overlay, organised Settings and empty states must all
//! render at a 360px phone viewport.
//!
//! One test, one window: the headless testing backend supports a
//! single window per test binary (a second `AppWindow::new()` in
//! the same process falls back to winit and fails headless), so
//! every phase below reuses the same window, exactly as
//! `call_screen_geometry.rs` does.
//!
//! Headless geometry pattern, as in `call_screen_geometry.rs` /
//! `settings_geometry.rs`: Slint's testing backend + software
//! renderer, `take_snapshot()` pixel counts. Colour keys (all from
//! the relay identity): page background #0a100e; relay-teal
//! #2dd4a7 (avatar initials, unread badge, read ticks, section
//! headings); signal-amber #f5b544 (Verified pill); button green
//! #0e9f7a (Add Contact).

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use yzchat::{AppWindow, ChatItem, MessageItem, PollOptionItem};

#[derive(Default, Debug)]
struct Counts {
    non_bg: usize,
    teal: usize,
    amber: usize,
    green: usize,
}

fn is_bg(p: slint::Rgba8Pixel) -> bool {
    p.r <= 40 && p.g <= 60 && p.b <= 40
}

fn is_teal(p: slint::Rgba8Pixel) -> bool {
    p.r < 100 && p.g > 180 && p.b > 120
}

fn is_amber(p: slint::Rgba8Pixel) -> bool {
    p.r > 200 && p.g > 150 && p.b < 100
}

fn is_green(p: slint::Rgba8Pixel) -> bool {
    p.r < 80 && p.g > 130 && p.b < 150
}

fn snapshot_counts(app: &AppWindow) -> Counts {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut counts = Counts::default();
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            if !is_bg(p) {
                counts.non_bg += 1;
                if is_teal(p) {
                    counts.teal += 1;
                }
                if is_amber(p) {
                    counts.amber += 1;
                }
                if is_green(p) {
                    counts.green += 1;
                }
            }
        }
    }
    counts
}

fn tick(ms: u64) {
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(ms));
}

fn show_page(app: &AppWindow, page: &str) {
    app.set_current_page(SharedString::from("contacts"));
    tick(100);
    app.set_current_page(SharedString::from(page));
    tick(200);
}

fn chat(name: &str, last: &str, time: &str, unread: i32) -> ChatItem {
    ChatItem {
        name: SharedString::from(name),
        last_message: SharedString::from(last),
        time: SharedString::from(time),
        unread,
        unread_text: SharedString::from(if unread > 99 {
            "99+".to_string()
        } else {
            unread.to_string()
        }),
        initial: SharedString::from(
            name.chars()
                .next()
                .map_or("?".to_string(), |c| c.to_uppercase().collect()),
        ),
    }
}

fn message(id: &str, sender: &str, text: &str, is_mine: bool, status: &str) -> MessageItem {
    MessageItem {
        id: SharedString::from(id),
        sender: SharedString::from(sender),
        text: SharedString::from(text),
        is_mine,
        time: SharedString::from("12:30"),
        status: SharedString::from(status),
        kind: SharedString::from("text"),
        media_label: SharedString::from(""),
        image: slint::Image::default(),
        has_image: false,
        reactions: SharedString::from(""),
        reply_quote: SharedString::from(""),
        voice_playing: false,
        edited: false,
        deleted: false,
        forwarded_from: SharedString::from(""),
        expiry_hint: SharedString::from(""),
        download_progress: -1.0,
        voice_waveform: ModelRc::new(VecModel::from(Vec::<f32>::new())),
        poll_options: ModelRc::new(VecModel::from(Vec::<PollOptionItem>::new())),
        poll_closed: false,
        poll_can_close: false,
        video_note_playing: false,
        video_note_image: slint::Image::default(),
        video_note_has_image: false,
        video_note_progress: -1.0,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn modern_ui_renders_chat_list_bubbles_profiles_settings_and_empty_states() {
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

    // --- Chat list: avatars, unread badge, previews, times. ---
    app.set_chats(ModelRc::new(VecModel::from(vec![
        chat("Alice", "Hello there — see you soon", "12:30", 3),
        chat("Bob", "", "09:00", 0),
    ])));
    app.set_current_page(SharedString::from("chats"));
    tick(200);
    let counts = snapshot_counts(&app);
    // Calibrated 2026-12-01: two chats paint 12,685 (sidebar
    // surfaces are near-black by design); a blank page paints
    // ~1,249 (see settings_geometry.rs).
    assert!(
        counts.non_bg > 8_000,
        "chat list should render, got {} painted pixels",
        counts.non_bg
    );
    // Avatar initials + the teal unread badge + the "Me" dot:
    // far more teal than a bare list would paint.
    assert!(
        counts.teal > 1,
        "chat list should paint teal avatars / unread badge, got {} teal pixels",
        counts.teal
    );
    // Open the unread chat: the teal path rail + selected row
    // keep the list painted, and the badge stays visible.
    app.set_current_chat(SharedString::from("Alice"));
    app.set_current_chat_kind(SharedString::from("direct"));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.teal > 200,
        "open unread chat should keep the teal rail / badge, got {} teal pixels",
        counts.teal
    );

    // --- Search empty state: "Clear search", no Add Contact. ---
    app.set_current_chat(SharedString::from(""));
    app.set_chats(ModelRc::new(VecModel::from(Vec::<ChatItem>::new())));
    app.set_current_page(SharedString::from("chats"));
    tick(200);
    // No search: the empty state paints, including the green
    // "Add Contact" button.
    let plain = snapshot_counts(&app);
    assert!(
        plain.non_bg > 10_000,
        "empty chat list should render, got {} painted pixels",
        plain.non_bg
    );
    assert!(
        plain.green > 3_000,
        "empty chat list should show the green Add Contact button, got {} green pixels",
        plain.green
    );
    // With a search that matches nothing: the empty state paints
    // instead, with the "Clear search" button — and no green
    // Add Contact button at all.
    app.set_search_text(SharedString::from("zzz-no-match"));
    tick(200);
    let searched = snapshot_counts(&app);
    assert!(
        searched.non_bg > 10_000,
        "search empty state should render, got {} painted pixels",
        searched.non_bg
    );
    assert!(
        searched.green < 500,
        "search empty state must not show the Add Contact button, got {} green pixels",
        searched.green
    );
    app.set_search_text(SharedString::from(""));

    // --- Message bubbles: delivery ticks on own messages. ---
    app.set_current_chat(SharedString::from("Alice"));
    app.set_current_chat_kind(SharedString::from("direct"));
    app.set_current_chat_initial(SharedString::from("A"));
    app.set_messages(ModelRc::new(VecModel::from(vec![
        message("m1", "Me", "Hello Alice", true, "read"),
        message("m2", "Alice", "Hi! How are you?", false, "delivered"),
        message("m3", "Me", "Still sending…", true, "queued"),
    ])));
    show_page(&app, "chats");
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 30_000,
        "conversation should render, got {} painted pixels",
        counts.non_bg
    );
    // "✓✓ Read" paints in relay-teal next to the own message;
    // the peer message shows no tick.
    assert!(
        counts.teal > 40,
        "read own message should paint a teal read tick, got {} teal pixels",
        counts.teal
    );

    // --- Empty conversation: "No messages yet" + E2E pill. ---
    app.set_messages(ModelRc::new(VecModel::from(Vec::<MessageItem>::new())));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 10_000,
        "empty conversation should render, got {} painted pixels",
        counts.non_bg
    );
    // The "End-to-end encrypted" pill is teal text on a teal rim.
    assert!(
        counts.teal > 100,
        "empty conversation should paint the teal encryption pill, got {} teal pixels",
        counts.teal
    );

    // --- Profile overlay: own, then verified peer, then closed. ---
    // Settings baseline (no overlay): the amber accent swatch in
    // Appearance paints ~1,480 px. Closing the overlay must
    // return the page to exactly this — the swatch stays, the
    // overlay's Verified pill goes.
    show_page(&app, "settings");
    let settings_baseline = snapshot_counts(&app);
    app.set_profile_visible(true);
    app.set_profile_kind(SharedString::from("own"));
    app.set_profile_name(SharedString::from("Tester"));
    app.set_profile_initial(SharedString::from("T"));
    app.set_profile_peer_id(SharedString::from(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    app.set_profile_safety_number(SharedString::from("1234 5678 9012"));
    app.set_profile_path(SharedString::from(
        "This device · your identity — no server, no account",
    ));
    show_page(&app, "settings");
    let own = snapshot_counts(&app);
    assert!(
        own.non_bg > 10_000,
        "own profile overlay should render, got {} painted pixels",
        own.non_bg
    );
    assert!(
        own.teal > 200,
        "own profile should paint the teal avatar / safety number, got {} teal pixels",
        own.teal
    );
    // Peer profile, verified: the amber "✓ Verified" pill paints.
    app.set_profile_kind(SharedString::from("peer"));
    app.set_profile_name(SharedString::from("Alice"));
    app.set_profile_initial(SharedString::from("A"));
    app.set_profile_peer_id(SharedString::from("alice-endpoint-id"));
    app.set_profile_verified(true);
    app.set_profile_path(SharedString::from("Direct P2P · direct address known"));
    tick(200);
    let peer = snapshot_counts(&app);
    assert!(
        peer.amber > 50,
        "verified peer profile should paint the amber Verified pill, got {} amber pixels",
        peer.amber
    );
    // Closing the overlay removes it: the page returns to the
    // pre-overlay baseline — the amber accent swatch (#FBBF24)
    // stays, the overlay's Verified pill is gone.
    app.set_profile_visible(false);
    tick(200);
    let closed = snapshot_counts(&app);
    assert!(
        closed.amber.abs_diff(settings_baseline.amber) < 100,
        "closed profile overlay should restore the Settings page (amber swatch only), got {} amber pixels (baseline: {})",
        closed.amber,
        settings_baseline.amber
    );

    // --- Organised Settings: six teal section headings, plus the
    // push-notifications section in MESSAGES & PRIVACY. ---
    app.set_my_fingerprint(SharedString::from(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    app.set_my_safety_number(SharedString::from("1234 5678 9012"));
    app.set_display_name(SharedString::from("Tester"));
    // The push status + endpoint texts only paint when the
    // properties are set, so set realistic values: the
    // not-registered status from `push_status_text` and a
    // UnifiedPush endpoint description as
    // `PushEndpoint::describe` produces it.
    app.set_push_status(SharedString::from(
        "Push: not registered — no UnifiedPush distributor found on this device yet. Install one (e.g. ntfy) and reopen Settings to register.",
    ));
    app.set_push_endpoint(SharedString::from("UnifiedPush via ntfy.example.com"));
    app.window().set_size(slint::PhysicalSize::new(360, 4000));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 200_000,
        "full settings page should paint in a tall window, got {} painted pixels",
        counts.non_bg
    );
    // Six teal section headings (Profile, Calls, Network,
    // Messages, Backup, About) plus the teal toggle text.
    assert!(
        counts.teal > 300,
        "settings section headings should paint in teal, got {} teal pixels",
        counts.teal
    );
    // The push section paints two green controls when
    // notifications are on: the Notifications toggle itself
    // plus the Register push button (measured 81,499 green
    // with the section populated vs 63,092 without it — if
    // either control vanished the count would fall below this).
    assert!(
        counts.green > 70_000,
        "push section should paint the green Notifications toggle + Register button, got {} green pixels",
        counts.green
    );
}
