# BundleLens – JavaScript Integrity Review

**Version 1.0.1 for Burp Suite Community Edition and Professional**

**Compare JavaScript builds using traffic already captured in Burp Suite.** BundleLens pairs script tags with the exact captured URL, compares the declared integrity hashes against up to four representations and shows whether the bytes or delivery settings changed after a baseline. It can also trace synthetic data through a staging build without collecting secrets.

BundleLens is a standalone Montoya extension for Burp Suite desktop. It sends no requests, executes no scripts and makes no registry or cloud lookups. It reads in-scope responses only. It has no dependency on another Burp extension.

## Start a review

1. Build with Maven as shown below or use the supplied `BundleLens.jar`. In **Extensions → Installed → Add**, select the Java extension and load it. Open the **BundleLens** tab.
2. Set **Target → Scope** to an application you are authorized to test. If the application loads scripts from a different host, only include it if it is also authorized.
3. Browse the application through Burp. Alternatively, choose **Import site map** or right-click up to 50 captured requests and choose **BundleLens · Review selected captures**. Turning off **Watch in scope** stops future automatic capture. It leaves explicit imports available.
4. Select **Set baseline** after the desired scripts are listed. Browse a new build or import new responses. Open **Changes** to compare them. A fresh capture matters because a site-map import can contain older responses.
5. Filter a table by its displayed text. **Review highlights** selects context-dependent rows such as multiple versions, mixed hash results, or embedded source counts. These indicators require interpretation.
6. Choose **Export** to save every retained table as HTML or JSON. Both formats use local aliases. The search box and highlight filter affect the interface only.

## Example review across two builds

A page declares a SHA-384 integrity value for `/app.js?v=1`. The hash describes release A. The page stays the same while the script changes. BundleLens answers two separate questions. Does any retained version match the page? Did the most recent script change since the baseline?

| Capture sequence | Integrity result | What to check |
| --- | --- | --- |
| Page only | Script not captured | Capture the script on the authorized test site. |
| Page and script A | Match | Select **Set baseline**. |
| Same URL now returns B | Mixed versions | **Changes** shows a content change. Check cache behavior and the release timeline. |
| Clear the session and capture only the original page and B | No match | Compare the two resources from this deployment with the intended release. |

A query change creates a separate resource. The [worked example in the offline suite](src/test/java/bundlelens/Suite.java) runs this sequence with two harmless JavaScript comments. Run `mvn clean verify` to reproduce it without network traffic to a target.

## Burp integration

- **Both editions** provide live Proxy and Repeater capture, manual review, site map import, reports and all eight tables. Each row has a searchable, read-only Burp editor. The search runs in the background 180 ms after the last keystroke. Switching tabs or changing a search discards stale results.
- **Professional** also registers a per-request passive check. When Burp schedules it, the check uses the supplied response and session summaries to report informational observations for an integrity difference across all retained versions, source maps with embedded string entries, or a session test marker. Repeated observations of the same type and exact URL are consolidated. Missing scripts, mixed versions, unsupported declarations and library hints stay in the tab. The check makes no requests.
- **Native evidence** includes the original exchange supplied by Burp. It can contain private data. Only the current exchange is attached to a comparison. Review the comparison in the Integrity tab. Native issues describe the evidence at audit time. Later captures and **Clear** do not revise Burp's issue history. Review project data and report settings before sharing.
- **Watch in scope** controls both live capture and the Professional passive check. Manual imports update the tab only. When switching applications or narrowing scope, clear the session first.

## Interpreting the eight views

| View | What it tells you |
| --- | --- |
| Bundles | Latest decoded size, up to four distinct byte versions per exact URL, copies at other URLs, source map status, cache directives and nosniff. Select a row for SHA-256 history and the latest SHA-384 digest. Verify any digest against a trusted release before deploying it. |
| Integrity | Compares a static script tag with captures for its exact URL, including the query. The strongest supported SHA-256, SHA-384 or SHA-512 metadata wins. Equal-strength alternatives are allowed. Missing responses, absent hashes, unsupported tokens and mixed versions stay distinct. |
| Source maps | Counts sources, embedded source strings, names and recognized package hints in regular version 3 maps. Supports captured map responses and bounded inline Base64 JSON maps. A SourceMap response header takes precedence over the script comment. It never downloads a map or reconstructs code. |
| Libraries | Groups selected banner labels by origin and reports a small fixed list of public package names seen in map paths. Private package names are discarded. Banner labels can be stale and do not establish a CVE or even runtime use. |
| Changes | Compares the most recently analyzed representation with the session baseline. Shows content, decoded byte count, cache directive names, nosniff, library labels and map reference metadata. Entries awaiting a new capture have no comparison. A URL change creates a new asset. |
| Pages | Summarizes static script tags, executable inline scripts, supported integrity declarations and excluded references. Client-side rendering can create additional scripts the parser never sees. |
| JSON | Counts objects, arrays, fields, depth and scalar values without retaining keys or scalar text. |
| Leak tests | Shows only matches to random test markers created in this session. Results include the synthetic category, representation and input type. No token or real credential detection, extraction, validation or replay is performed. |

**Match** means every retained version agrees with the supported metadata. **Mixed versions** means only some agree. **No match** means none of the retained bytes agree. Captures may come from different builds, cache entries, sessions or users. No result proves tampering or establishes browser enforcement. Only declarations with supported metadata and a captured script contribute to the comparison count.

## Test a staging build with synthetic data

In **Leak tests**, select and copy one of the four generated markers. Use the matching marker in a test-only fixture you control in place of a password, key, session identifier or personal field. Never substitute a real secret. Exercise your normal staging build or browser flow with Burp configured to capture it.

BundleLens recognizes the literal marker, its standalone Base64 representation and selected single-layer percent, hexadecimal and Unicode byte escapes. It also checks decoded gzip or deflate responses and supported inline maps. A positive result shows where synthetic data reached the client. Review whether that flow was expected. An empty table cannot rule out sensitive data, other encodings or uncaptured responses. Test hits retain the latest positive capture for an asset until cleared or evicted. **Clear** rotates the markers, resets the baseline and removes session results. It leaves the original Burp history unchanged.

## Scope and privacy

- Processing is restricted to in-scope HTTP 200 GETs of recognized JavaScript, HTML, JSON or source map types. Attachments, ranges, ambiguous framing and mismatched lengths are excluded. Burp may already have transformed a response.
- URL matching uses a random per-session salt. Paths and queries participate in matching. The interface displays origins, shortened filenames, a query indicator and a short local ID. Ordinary filenames can contain business information. Reports omit URLs, filenames, query values, script bodies, credentials, raw hashes and marker values. Library labels, counts and capture times can still reveal project information. Review reports before sharing.
- Processing uses temporary byte buffers. Retained analysis contains summaries, fingerprints and metadata. BundleLens retains no original source or response bodies in its session summaries or exports. Clear after narrowing scope or switching projects. Unload stops the queue and timer. No state is restored on restart.
- The report is a snapshot of all retained tables. Alias numbers are local to each report. Neither the HTML nor JSON report includes a mapping back to the URLs.
- Response inputs are capped at 2 MiB each. Identity, gzip and zlib-wrapped deflate are supported up to 4 MiB decoded for scripts and maps, or 512 KiB for HTML and JSON. Brotli, unsupported charsets for HTML, malformed maps and oversized responses may be skipped. A skipped count includes queue overload and parsing failures. Ordinary out-of-scope and ineligible responses are ignored.
- The session holds up to 500 script URLs, 100 pages, 200 map responses, 200 JSON summaries and 200 positive marker records. The import processes each site map node in turn, reading at most 1,500 in-scope nodes. The filter returns no matches to the result list. Burp may still traverse additional nodes. Only the first 48 script elements per page are considered. At most eight jobs wait in the capture queue. A busy queue can cause skipped captures.
- Version detection uses a 32 KiB prefix. Source map annotations are recognized near the end of a script, with a 384 KiB search bound for long inline maps. Indexed maps, mapping-coordinate validation and dynamic script execution are outside this tool. JSON traversal has a 48-level nesting limit and a 100,000-step budget. Escape normalization examines at most 100,000 byte escapes per response.

## Diagnostics

If a capture is skipped, check its scope, method, status, media type, encoding and size first. For background failures, open the extension error stream in Burp. It includes the processing stage, exception class, stack frames and cause chain. Messages are omitted because parsers and file operations can include response text, URLs or local paths. The first failure of each class at a given stage is logged once per 30 seconds. Clear or unload the extension to retire outstanding work.

## Build and tests

Use JDK 17 or 21 and Maven 3.9 or newer. In the directory containing `pom.xml` run

```sh
mvn clean verify
```

Load **`target/BundleLens.jar`**. The original thin JAR is missing the bundled dependencies. Burp provides the Montoya API. Maven retrieves build dependencies on the first run. The packaged extension runs offline. The test phase executes the assertion suite in a headless JVM and prints a PASS line. Synthetic HTTP objects exercise registration in both editions, issue consolidation, a 1,600-node site map, diagnostic privacy, filter cancellation and cleanup. Tests also cover malformed and compressed data, scope checks, query isolation, script integrity, version comparisons, map summaries, marker rotation, report privacy and all eight Swing tabs. These tests do not launch Burp or contact any target. Live host compatibility should be checked in the intended Burp installation.

Built with [Montoya API](https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api/2026.7), [jsoup](https://jsoup.org/) and [Gson](https://github.com/google/gson). The packaged dependencies are relocated into private namespaces and their licenses are included in the JAR. For technical context see [Subresource Integrity](https://www.w3.org/TR/sri/), [ECMA-426 source maps](https://tc39.es/ecma426/) and the [SourceMap response header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/SourceMap).
