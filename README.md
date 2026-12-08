# Passive Endpoint Inventory

Standalone local Python app for importing existing Burp Suite XML exports and browser HAR files. It groups observed requests into route patterns and lists methods, status codes, query/body parameter names and optional `X-IDOR-Context` identity markers.

## Run
Requires Python 3.10+; no third-party packages.

```bash
python3 server.py
```
Open http://127.0.0.1:8766 and stop with Ctrl+C. The SQLite database is created beside `server.py`.

## Burp XML
In Burp Community: Proxy → HTTP history → select relevant items → right-click → Save items (wording varies) → choose XML. Import the resulting `.xml`.

## HAR
In Chromium DevTools: Network → browse your authorized test app → Export HAR. Import the `.har`.

## IDOR analysis workspace

The dashboard includes two additional passive analysis views:

- **Object ID detection** recognises common identifier-shaped path segments and parameter names such as `user_id`, `account_id`, `document_id`, `order_id`, `userId`, and UUID-style path values. It groups identifiers by inferred resource name and whether they appeared in the path, query string, or body parameter names. Values are not stored.
- **Resource workflows** groups related route patterns by resource and sorts them into a readable route progression, for example `/api/orders` → `/api/orders/{id}` → `/api/orders/{id}/documents`. These are structural guesses based on route names, not proof of application relationships.
- **IDOR review indicators** assigns Strong, Moderate, or Weak review signals using offline clues: resource-specific identifier names, identifier-shaped path segments, mutation methods combined with IDs, nested resource paths, and the same route observed under multiple identity markers. The dashboard explains the reasons for each signal.

### Interpreting the indicators

- **Strong:** several structural clues overlap. Review these routes earlier, especially when the same route was observed under multiple identity markers.
- **Moderate:** an object identifier is present, but the available metadata offers less context.
- **Weak:** no object-ID pattern was detected. This does not rule out collection-level or indirect-object authorization issues.

These are prioritisation hints, **not vulnerability detections or probability estimates**. A route with an ID can be correctly protected; a route without an ID can still expose another user's data. Confirm authorization expectations and outcomes manually in an explicitly authorised test environment. The analysis does not replay requests or contact targets.

## Managing imported requests

- Enable **Import behaviour: Add to existing requests, or Clear previous requests before each import** before importing to replace the current request inventory with the newly imported file. This is optional and off by default.
- Use **Clear all requests** to empty the request inventory manually.
- Both actions keep the import history; they remove request rows only.

## Passive-only guarantee
The application binds to localhost and has no target-request, crawler, replay, or brute-force functionality. It parses uploaded files only.

## Data minimization
It does not store raw requests/responses, cookies, Authorization headers, query values, or body values. It stores route patterns, parameter names, host, method, status, content type, timestamps, and the optional identity marker. Numeric IDs, UUIDs and long hex path segments are heuristically replaced with placeholders.

If identity markers are absent, entries appear as Unassigned. HAR/Burp exports do not inherently include Chrome profile names; export sessions separately or use the marker when available.

Delete `inventory.sqlite3` with the server stopped to reset imported metadata.
