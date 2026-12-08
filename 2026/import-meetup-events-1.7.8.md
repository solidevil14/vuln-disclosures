# Import Meetup Events <= 1.7.8 - Unauthenticated Arbitrary Shortcode Execution

| Field | Value |
|---|---|
| Product | Import Meetup Events (WordPress plugin) |
| Plugin page | https://wordpress.org/plugins/import-meetup-events/ |
| Vendor | Xylus Themes |
| Affected versions | <= 1.7.8 |
| Fixed version | 1.7.9 |
| Vulnerability type | Arbitrary Shortcode Execution |
| CWE | CWE-94: Improper Control of Generation of Code ('Code Injection') |
| Authentication | None (unauthenticated) |
| CVSS 4.0 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N |
| CVSS 3.1 | 6.5 Medium (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N) |
| CVE | Pending (requested from MITRE CNA-LR) |
| Researcher | abiyoka |

## Summary

The Import Meetup Events plugin for WordPress is vulnerable to arbitrary
shortcode execution in all versions up to, and including, 1.7.8. The AJAX
action `ime_load_paged_events` is reachable by unauthenticated users and
passes attacker-controlled input into `do_shortcode()` without adequate
neutralization. An unauthenticated attacker can execute any shortcode
registered on the target site, with attributes of their choice.

## Affected Component

- File: `includes/class-import-meetup-events-ajax.php` (lines 25-49, v1.7.8)
- AJAX action: `ime_load_paged_events`
- Hooks: `wp_ajax_ime_load_paged_events` and `wp_ajax_nopriv_ime_load_paged_events`

## Root Cause

1. **No access control.** The handler is registered for anonymous users
   via `wp_ajax_nopriv_` and performs no nonce check and no capability
   check.

2. **Shortcode string built from user input.** The handler decodes JSON
   from `$_POST['atts']` and concatenates each key/value pair into a
   shortcode string, which is then executed:

   ```php
   $shortcode_atts .= ' ' . sanitize_key( $key ) . '="' . esc_attr( $value ) . '"';
   $html = do_shortcode( '[meetup_events' . $shortcode_atts . ']' );
   ```

3. **`esc_attr()` is the wrong escaping context.** `esc_attr()` encodes
   characters that are meaningful in HTML attributes (`"`, `'`, `<`, `>`,
   `&`), but it does not encode `]` or `[`. These are the characters that
   delimit shortcodes. A value such as:

   ```
   x] [any_shortcode att=value
   ```

   closes the `[meetup_events]` tag early. WordPress then parses the
   remainder as a new, attacker-chosen shortcode with attacker-chosen
   attributes.

## Impact

An unauthenticated attacker can execute any shortcode registered on the
site (by WordPress core, the active theme, or any active plugin) with
arbitrary attributes, and receive the rendered output in the AJAX response.

The practical impact depends on which shortcodes are available on the
target site. It can include disclosure of content that a shortcode renders
(for example, content otherwise restricted to specific pages or contexts),
and triggering side effects implemented by third-party shortcodes. The
attack requires a single HTTP request and no user interaction.

## Proof of Concept

Tested on WordPress 7.x / PHP 8.2 with an unmodified copy of Import Meetup
Events 1.7.8.

To demonstrate execution without relying on a specific third-party plugin,
a test shortcode `probe_shortcode` was registered in the lab environment.
It returns a marker string and writes a side-effect file when executed.

Request:

```bash
curl -s -X POST "http://localhost/wp-admin/admin-ajax.php" \
  --data-urlencode "action=ime_load_paged_events" \
  --data-urlencode 'atts={"k":"x] [probe_shortcode pwned=1"}' \
  --data-urlencode "page=1"
```

Result: the injected `[probe_shortcode pwned=1]` executes. Its output is
returned inside the JSON response and its side effect is written to disk.
No authentication, cookie, or nonce is required.

Negative control: the sibling plugin Import Eventbrite Events 1.8.5 uses a
similar endpoint but builds the attribute string with `http_build_query()`,
which encodes `[` and `]`. The same payload does not break out there.

## Fix

Version 1.7.9 hardens the endpoint. From the vendor changelog:

> FIXED: Hardened public AJAX pagination endpoint with strict attribute
> allowlist and rate limiting. Reported by abiyoka.

**Remediation:** update Import Meetup Events to version 1.7.9 or later.

## Related

- CVE-2026-141455: the same `esc_attr()` → `do_shortcode()` pattern in WP
  Event Aggregator by the same vendor, fixed in 1.9.6. Import Meetup Events
  additionally lacked the nonce check present in that plugin.

## Disclosure Timeline

| Date | Event |
|---|---|
| 2026-12-03 | Vulnerability reported privately to Xylus Themes by email, with PoC |
| 2026-12-04 | Vendor acknowledged the report and released 1.7.9 with the fix, crediting the researcher |
| 2026-12-08 | Public disclosure (this advisory) |
| TBD | CVE ID assigned |

## References

- Plugin page and changelog: https://wordpress.org/plugins/import-meetup-events/#developers
- Code diff 1.7.8 → 1.7.9: https://plugins.trac.wordpress.org/changeset?old_path=/import-meetup-events/tags/1.7.8&new_path=/import-meetup-events/tags/1.7.9

## Credit

Discovered and reported by **abiyoka**.
