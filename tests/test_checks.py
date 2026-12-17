from headerguard.checks import FAIL, PASS, WARN, grade, run_checks


def by_header(findings):
    return {f.header: f for f in findings}


STRONG = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
    "Server": "nginx",
}


def test_strong_headers_score_full_marks():
    findings = run_checks(STRONG, https=True)
    assert all(f.status == PASS for f in findings), [f for f in findings if f.status != PASS]
    assert sum(f.points for f in findings) == 100


def test_no_headers_grades_f():
    findings = run_checks({}, https=True)
    score = sum(f.points for f in findings)
    assert grade(score) == "F"
    assert by_header(findings)["Content-Security-Policy"].status == FAIL


def test_header_names_are_case_insensitive():
    findings = run_checks({k.upper(): v for k, v in STRONG.items()}, https=True)
    assert sum(f.points for f in findings) == 100


def test_hsts_short_max_age_warns():
    f = by_header(run_checks({"Strict-Transport-Security": "max-age=300"}, https=True))
    assert f["Strict-Transport-Security"].status == WARN


def test_hsts_fails_on_plain_http_even_if_sent():
    f = by_header(run_checks(STRONG, https=False))
    assert f["Strict-Transport-Security"].status == FAIL


def test_csp_unsafe_inline_warns_but_nonce_passes():
    weak = by_header(run_checks({"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}, True))
    assert weak["Content-Security-Policy"].status == WARN
    ok = by_header(run_checks({"Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'nonce-x'"}, True))
    assert ok["Content-Security-Policy"].status == PASS


def test_csp_wildcard_and_scheme_sources_warn():
    for policy in ("default-src *", "script-src https:", "script-src 'self' data:"):
        f = by_header(run_checks({"Content-Security-Policy": policy}, True))
        assert f["Content-Security-Policy"].status == WARN, policy


def test_csp_report_only_is_partial():
    f = by_header(run_checks({"Content-Security-Policy-Report-Only": "default-src 'self'"}, True))
    assert f["Content-Security-Policy"].status == WARN


def test_framing_accepts_xfo_or_frame_ancestors():
    assert by_header(run_checks({"X-Frame-Options": "sameorigin"}, True))["Clickjacking protection"].status == PASS
    assert by_header(run_checks({"X-Frame-Options": "ALLOW-FROM x"}, True))["Clickjacking protection"].status == FAIL


def test_referrer_last_token_wins():
    f = by_header(run_checks({"Referrer-Policy": "unsafe-url, no-referrer"}, True))
    assert f["Referrer-Policy"].status == PASS
    f = by_header(run_checks({"Referrer-Policy": "unsafe-url"}, True))
    assert f["Referrer-Policy"].status == FAIL


def test_version_disclosure_warns():
    f = by_header(run_checks({"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1"}, True))
    assert f["Information disclosure"].status == WARN
    assert "PHP/8.1" in f["Information disclosure"].message


def test_grade_boundaries():
    assert [grade(s) for s in (100, 90, 89, 75, 60, 40, 39)] == ["A", "A", "B", "B", "C", "D", "F"]
