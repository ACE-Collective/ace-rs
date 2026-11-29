use std::path::Path;

use ace_hunt::LoadOptions;

use super::*;

fn utc(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("a time")
        .with_timezone(&Utc)
}

/// ace3's time spec, MM/DD/YYYY:HH:MM:SS, in UTC unless `--timezone` names a zone; a local time a
/// zone has twice, or never, is refused rather than guessed.
#[test]
fn times_are_ace3_s_spec_in_the_zone_given() {
    assert_eq!(
        parse_time("07/01/2026:12:00:00", chrono_tz::UTC).expect("a time"),
        utc("2026-07-01T12:00:00Z")
    );
    assert_eq!(
        parse_time("07/01/2026:12:00:00", chrono_tz::America::New_York).expect("a time"),
        utc("2026-07-01T16:00:00Z")
    );
    let wrong = parse_time("2026-07-01 12:00:00", chrono_tz::UTC).expect_err("not the spec");
    assert!(wrong.to_string().contains("MM/DD/YYYY:HH:MM:SS"), "{wrong}");
    let twice =
        parse_time("11/01/2026:01:30:00", chrono_tz::America::New_York).expect_err("ambiguous");
    assert!(twice.to_string().contains("happens twice"), "{twice}");
    let never =
        parse_time("03/08/2026:02:30:00", chrono_tz::America::New_York).expect_err("skipped");
    assert!(never.to_string().contains("doesn't happen"), "{never}");
}

fn hunt(dir: &Path, name: &str) -> Hunt {
    let path = dir.join(format!("{}.yaml", name.replace(' ', "_")));
    std::fs::write(
        &path,
        format!(
            "rule:\n  uuid: 00000000-0000-0000-0000-00000000d001\n  name: {name}\n  type: splunk\n  \
             enabled: true\n  description: d\n  alert_type: a\n  frequency: '00:05:00'\n  \
             time_range: '00:05:00'\n  full_coverage: false\n  use_index_time: true\n  \
             query: index=main\n"
        ),
    )
    .expect("writes");
    ace_hunt::load_hunt(
        &path,
        &ace_hunt::types::Splunk::default(),
        &LoadOptions::default(),
    )
    .expect("loads")
}

/// NAME is a hunt's name, ignoring case, or a part of exactly one hunt's name. Where ace3 runs the
/// first hunt whose name contains it, a part two names share is refused, naming both, so a hand run
/// never searches with a hunt the author didn't mean.
#[test]
fn a_name_picks_one_hunt_or_none() {
    let dir = tempfile::tempdir().expect("a directory");
    let hunts = vec![
        hunt(dir.path(), "vpn logins"),
        hunt(dir.path(), "vpn logins from abroad"),
        hunt(dir.path(), "mail forwarding rule"),
    ];
    assert_eq!(pick(&hunts, "VPN Logins"), Ok(0), "its whole name wins");
    assert_eq!(pick(&hunts, "abroad"), Ok(1));
    assert_eq!(pick(&hunts, "FORWARDING"), Ok(2));
    assert_eq!(
        pick(&hunts, "vpn"),
        Err(
            "vpn is in the names of 2 hunts, so it names none of them: vpn logins, vpn logins \
             from abroad"
                .to_owned()
        )
    );
    assert_eq!(pick(&hunts, "dns"), Err("unknown hunt dns".to_owned()));
}
