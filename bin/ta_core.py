"""Collection engine: REST pull and S3-compatible object pull.

No Splunk import here, so the whole module runs in unit tests.
"""
import base64
import csv
import datetime as dt
import email.utils
import gzip
import hashlib
import hmac
import io
import itertools
import json
import random
import re
import time
from urllib.parse import quote, urljoin, urlsplit

import requests

RETRY_STATUS = (429, 500, 502, 503, 504)
MAX_IDS = 20000
MAX_PAGES = 10000


class ApiError(Exception):
    """The remote service refused a request or answered something unusable."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------ helpers
def tmpl(text, ctx):
    return re.sub(r"\{(\w+)\}", lambda m: str(ctx.get(m.group(1), m.group(0))), text)


def dig(obj, path):
    if not path:
        return obj
    if isinstance(obj, dict) and path in obj:  # a key that holds a dot, such as @odata.nextLink
        return obj[path]
    for key in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def parse_ts(value):
    """Epoch seconds from epoch s/ms/us/ns or an ISO 8601 text; None if neither. No zone means UTC."""
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, str) and re.fullmatch(r"\d+(\.\d+)?", value):
        value = float(value)
    if isinstance(value, (int, float)):
        for limit, div in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
            if value >= limit:
                return value / div
        return float(value)
    m = re.match(
        r"(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?)?\s*(Z|UTC|[+-]\d\d:?\d\d)?$",
        str(value).strip(),
    )
    if not m:
        return None
    y, mo, d, h, mi, s, frac, zone = m.groups()
    try:
        base = dt.datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), min(int(s or 0), 59),
                           tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return None
    if frac:
        base += float("0." + frac)
    if zone and zone[0] in "+-":
        z = zone.replace(":", "")
        off = int(z[1:3]) * 3600 + int(z[3:5]) * 60
        base -= off if z[0] == "+" else -off
    return base


def fmt_ts(epoch, style):
    if style == "epoch":
        return int(epoch)
    if style == "epoch_ms":
        return int(epoch * 1000)
    d = dt.datetime.fromtimestamp(epoch, dt.timezone.utc)
    return d.strftime({
        "iso": "%Y-%m-%dT%H:%M:%SZ",
        "iso_ms": "%Y-%m-%dT%H:%M:%S.000Z",
        "iso_nz": "%Y-%m-%dT%H:%M:%S",
        "sql": "%Y-%m-%d %H:%M:%S",
        "date": "%Y-%m-%d",
        "dmy": "%d/%m/%Y",
    }[style])


# --------------------------------------------------------------------- HTTP
class Http:
    """HTTP client with retries. Every outbound call of the add-on goes through it, so the proxy always applies."""

    def __init__(self, proxies=None, timeout=60, retries=5, sleep=time.sleep, log=None, require_https=True):
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.proxies = proxies or {}
        self.timeout, self.retries, self.sleep, self.log = timeout, retries, sleep, log
        self.require_https = require_https
        self.session.headers["User-Agent"] = "Splunk-Add-on/1.0"

    def call(self, method, url, **kw):
        if self.require_https and not url.lower().startswith("https://"):
            raise ApiError("Only https:// URLs are allowed")
        where = url.split("?")[0]
        for attempt in range(self.retries + 1):
            wait, why, status = None, "", None
            try:
                # A redirect could carry a credential header to another host: never follow one.
                resp = self.session.request(method, url, timeout=self.timeout, allow_redirects=False, **kw)
                status = resp.status_code
                if status < 300:
                    return resp
                why = "HTTP %s" % status
                if status not in RETRY_STATUS:
                    raise ApiError("%s %s: %s %s" % (method, where, why, resp.text[:300]), status)
                wait = self._retry_after(resp.headers.get("Retry-After"))
            except (requests.ConnectionError, requests.Timeout) as exc:
                why = type(exc).__name__
            if attempt == self.retries:
                raise ApiError("%s %s: %s after %d attempts" % (method, where, why, attempt + 1), status)
            wait = min(2 ** attempt, 60) + random.random() if wait is None else wait
            if self.log:
                self.log.warning("%s %s: %s, retry in %.0f s", method, where, why, wait)
            self.sleep(wait)

    @staticmethod
    def _retry_after(value):
        if not value:
            return None
        if value.isdigit():
            return min(int(value), 300)
        try:
            return max(0, min(email.utils.parsedate_to_datetime(value).timestamp() - time.time(), 300))
        except (TypeError, ValueError):
            return None

    def json(self, method, url, **kw):
        resp = self.call(method, url, **kw)
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            raise ApiError("%s %s: the answer is not JSON" % (method, url.split("?")[0]), resp.status_code)


# --------------------------------------------------------------------- auth
class Auth:
    def __init__(self, spec, ctx, http):
        self.spec, self.ctx, self.http, self.expires = spec, dict(ctx), http, 0

    def kwargs(self):
        token = self.spec.get("token")
        if token and time.time() >= self.expires:
            kw = {"headers": {"Accept": "application/json"}}
            if token.get("basic"):
                kw["auth"] = tuple(self.ctx.get(k, "") for k in token["basic"])
            for kind in ("json", "data"):
                if kind in token:
                    kw[kind] = {k: tmpl(v, self.ctx) for k, v in token[kind].items() if tmpl(v, self.ctx) != ""}
            body = self.http.json("POST", tmpl(token["url"], self.ctx), **kw)
            value = dig(body, token["field"])
            if not value:
                raise ApiError("The token endpoint returned no token")
            self.ctx["token"] = value
            self.expires = time.time() + token.get("ttl", 240)
        kw = {"headers": {"Accept": "application/json"}}
        kw["headers"].update({k: tmpl(v, self.ctx) for k, v in self.spec.get("headers", {}).items()})
        if self.spec.get("basic"):
            kw["auth"] = tuple(self.ctx.get(k, "") for k in self.spec["basic"])
        if self.ctx.get("ca_file"):
            kw["verify"] = self.ctx["ca_file"]
        return kw


# -------------------------------------------------------------- deduplication
class Window:
    """Keeps the newest time seen and the ids that the next poll may be served again."""

    def __init__(self, state, start, overlap):
        self.state = state
        self.since = state.get("since", start)
        self.floor = self.since - overlap
        self.overlap = overlap
        self.ids = dict(state.get("ids", {}))
        self.newest = self.since

    def is_new(self, key, ts):
        if ts < self.floor or key in self.ids:
            return False
        self.ids[key] = ts
        self.newest = max(self.newest, ts)
        return True

    def commit(self, advance=True):
        since = self.newest if advance else self.since
        keep = {k: t for k, t in self.ids.items() if t >= since - self.overlap}
        if len(keep) > MAX_IDS:
            keep = dict(sorted(keep.items(), key=lambda kv: kv[1])[-MAX_IDS:])
        self.state["since"], self.state["ids"] = since, keep


def record_key(rec, path):
    value = dig(rec, path) if path else None
    if value in (None, ""):
        value = json.dumps(rec, sort_keys=True, default=str)
    return hashlib.sha1(str(value).encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------- REST pull
def collect(spec, ctx, state, http, emit, save, now=None):
    """Poll one stream once. emit(record, epoch) is called for each new record, save() after each safe point."""
    now = time.time() if now is None else now
    if spec.get("clean") == "odata":
        sent = emit

        def emit(rec, stamp):
            sent(odata_clean(rec), stamp)
    if spec.get("handler"):
        return HANDLERS[spec["handler"]](spec, ctx, state, http, emit, save, now)
    return _pull(spec, ctx, state, http, emit, save, now)


def _same_origin(url, base):
    a, b = urlsplit(url), urlsplit(base)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def _pull(spec, ctx, state, http, emit, save, now):
    auth = Auth(spec, ctx, http)
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, spec.get("overlap", 300))
    page = spec.get("page") or {}
    size = page.get("size")
    params = {k: (tmpl(v, ctx) if isinstance(v, str) else v) for k, v in spec.get("params", {}).items()}
    params = {k: v for k, v in params.items() if v != ""}
    if spec.get("start"):
        name, style = spec["start"][:2]
        pattern = spec["start"][2] if len(spec["start"]) > 2 else "%s"
        value = fmt_ts(win.floor, style)
        params[name] = value if pattern == "%s" else pattern % value
    if spec.get("end"):
        params[spec["end"][0]] = fmt_ts(now, spec["end"][1])
    if page.get("size_param"):
        params[page["size_param"]] = size
    kind = page.get("type")
    position = page.get("start", 0 if kind == "offset" else 1)
    if kind in ("page", "offset", "page_next"):
        params[page["param"]] = position
    base = url = tmpl(spec["url"], ctx)
    asc, count, seen_pages = spec.get("order") == "asc", 0, set()
    try:
        for _ in range(MAX_PAGES):
            kw = auth.kwargs()
            if spec.get("send") == "json":
                kw["json"] = params
            elif params:
                kw["params"] = params
            body = http.json(spec.get("method", "GET"), url, **kw)
            recs = dig(body, spec.get("records", ""))
            recs = [] if recs is None else recs if isinstance(recs, list) else [recs]
            older = False
            for rec in recs:
                ts = parse_ts(dig(rec, spec["time"]))
                stamp = now if ts is None else ts
                older = older or stamp < win.floor
                if win.is_new(record_key(rec, spec.get("id")), stamp):
                    emit(rec, stamp)
                    count += 1
            if asc:
                win.commit()
                save()
            if spec.get("order") == "desc" and older:
                break
            # next page
            if kind in ("page", "offset"):
                if len(recs) < size:
                    break
                position += size if kind == "offset" else 1
                params[page["param"]] = position
                continue
            if kind not in ("page_next", "cursor", "url"):
                break
            nxt = dig(body, page["path"])
            if not nxt or str(nxt) in seen_pages:
                break
            seen_pages.add(str(nxt))
            if kind == "url":
                url = urljoin(base, str(nxt))
                if not _same_origin(url, base):
                    raise ApiError("The next page points to another host: refused")
                params = {}
            else:
                if page.get("only"):
                    params = {k: v for k, v in params.items() if k == page.get("size_param")}
                params[page["param"]] = nxt
    except Exception:
        # Remember what was sent, but do not move the start: the next poll fills the gap without duplicates.
        win.commit(advance=asc)
        save()
        raise
    win.commit()
    save()
    return count


# ----------------------------------------------------------- vendor handlers
def _id_stream(spec, ctx, state, http, emit, save, now):
    """Records are read by increasing numeric id (startid); an optional delta call returns the updated ones."""
    auth, count = Auth(spec, ctx, http), 0
    url, take = tmpl(spec["url"], ctx), 1000
    days = max(1, int(ctx.get("lookback_hours", 24)) // 24)
    while not state.get("history_done"):
        params = {"take": take}
        if state.get("start_id") is None:
            params["days"] = days
            if spec.get("delta"):
                params["startid"] = 0
        else:
            params["startid"] = state["start_id"]
        body = http.json("GET", url, params=params, **auth.kwargs())
        recs = dig(body, spec.get("records", "")) or []
        for rec in recs:
            emit(rec, parse_ts(dig(rec, spec["time"])) or now)
            count += 1
        if recs:
            state["start_id"] = max(int(r["id"]) for r in recs) + 1
        done = not recs if spec.get("delta") else len(recs) < take
        if done:
            if spec.get("delta"):
                state["delta_time"] = body.get("timeNow")
                state["history_done"] = True
            save()
            return count
        save()
    body = http.json("GET", url, params={"deltaTime": state["delta_time"]}, **auth.kwargs())
    for rec in body.get("entries") or []:
        emit(rec, parse_ts(dig(rec, spec["time"])) or now)
        count += 1
    state["delta_time"] = body.get("timeNow", state["delta_time"])
    save()
    return count


def _day_stream(spec, ctx, state, http, emit, save, now):
    """The API only filters by whole days: read day by day and drop what was already sent."""
    auth, count = Auth(spec, ctx, http), 0
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 86400)
    day = win.since - win.since % 86400
    while day <= now:
        params = {"from": fmt_ts(day, "dmy"), "to": fmt_ts(day + 86400, "dmy")}
        for rec in http.json("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs()) or []:
            stamp = parse_ts(dig(rec, spec["time"])) or now
            if win.is_new(record_key(rec, None), stamp):
                emit(rec, stamp)
                count += 1
        win.commit()
        save()
        day += 86400
    return count


def _thor(spec, ctx, state, http, emit, save, now):
    """Finished scans first, then the JSON log of each one."""
    auth, count, base = Auth(spec, ctx, http), 0, ctx["url"].rstrip("/")
    since = int(state.get("since", now - int(ctx.get("lookback_hours", 24)) * 3600))
    done, offset, scans = set(state.get("scans", [])), 0, []
    while True:
        body = http.json("GET", base + "/v1/scan/search", params={
            "limit": 100, "offset": offset, "order_dir": "ASC", "order_field": "last_launcher_update",
            "condition": 'last_launcher_update >= %d AND (status = "successful" OR status = "failed")' % since,
        }, **auth.kwargs())
        data = body.get("data") or []
        scans += [s for s in data if not s.get("logs_encrypted") and "thor.json" in (s.get("available_logs") or [])]
        offset += 100
        if len(data) < 100:
            break
    for scan in scans:
        if scan["id"] in done:
            continue
        text = http.call("GET", base + "/v1/scan/log", params={"scan": scan["id"], "log": "thor.json"},
                         **auth.kwargs()).text
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            rec.setdefault("scan_id", scan["id"])
            emit(rec, parse_ts(rec.get("time")) or now)
            count += 1
        update = parse_ts(scan.get("last_launcher_update")) or since
        done = {scan["id"]} if update > since else done | {scan["id"]}
        since = max(since, int(update))
        state["since"], state["scans"] = since, sorted(done)
        save()
    return count


def _greenhouse(spec, ctx, state, http, emit, save, now):
    auth, count = Auth(spec, ctx, http), 0
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 300)
    params = {"paging": "true", "after_time": fmt_ts(win.floor, "iso"), "before_time": fmt_ts(now, "iso")}
    extra = {}
    try:
        for _ in range(MAX_PAGES):
            kw = auth.kwargs()
            kw["headers"].update({"Size": "500"}, **extra)
            body = http.json("GET", tmpl(spec["url"], ctx), params=params, **kw)
            for rec in body.get("results") or []:
                stamp = parse_ts(rec.get("event_time")) or now
                if win.is_new(record_key(rec, None), stamp):
                    emit(rec, stamp)
                    count += 1
            paging = body.get("paging") or {}
            if not paging.get("next_search_after"):
                break
            extra = {"Pit-Id": str(paging["pit_id"]), "Search-After": str(paging["next_search_after"])}
    except Exception:
        win.commit(advance=False)
        save()
        raise
    win.commit()
    save()
    return count


def _smartsheet(spec, ctx, state, http, emit, save, now):
    auth, count = Auth(spec, ctx, http), 0
    for _ in range(MAX_PAGES):
        params = {"maxCount": 1000}
        if state.get("position"):
            params["streamPosition"] = state["position"]
        else:
            params["since"] = fmt_ts(now - int(ctx.get("lookback_hours", 24)) * 3600, "iso")
        body = http.json("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs())
        for rec in body.get("data") or []:
            emit(rec, parse_ts(rec.get("eventTimestamp")) or now)
            count += 1
        state["position"] = body.get("nextStreamPosition") or state.get("position")
        save()
        if not body.get("moreAvailable"):
            break
    return count


def _metabase(spec, ctx, state, http, emit, save, now):
    auth, count, table, col = Auth(spec, ctx, http), 0, spec["table"], spec["time"]
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 120)
    offset, size = 0, 2000
    while True:
        # Table and column come from the add-on, dates are formatted here: no user text reaches the SQL.
        sql = "SELECT * FROM %s WHERE %s >= '%s' AND %s < '%s' ORDER BY %s ASC, id ASC LIMIT %d OFFSET %d" % (
            table, col, fmt_ts(win.floor, "sql"), col, fmt_ts(now, "sql"), col, size, offset)
        rows = http.json("POST", ctx["url"].rstrip("/") + "/api/dataset/json", json={
            "database": int(ctx["database_id"]), "type": "native", "parameters": [],
            "native": {"query": sql, "template-tags": {}}}, **auth.kwargs())
        if not isinstance(rows, list):
            raise ApiError("Metabase query failed: %s" % str(dig(rows, "error") or "unexpected answer")[:200])
        for rec in rows:
            stamp = parse_ts(rec.get(col)) or now
            if win.is_new(record_key(rec, "id"), stamp):
                emit(dict(rec, metabase_table=table), stamp)
                count += 1
        win.commit(advance=len(rows) < size)
        save()
        if len(rows) < size:
            return count
        offset += size


# ----------------------------------------------------- S3-compatible storage
def _sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def s3_headers(method, url, query, region, access, secret, now=None):
    """AWS Signature Version 4 for a request without a body."""
    stamp = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day, parts = stamp[:8], urlsplit(url)
    empty = hashlib.sha256(b"").hexdigest()
    signed = {"host": parts.netloc, "x-amz-content-sha256": empty, "x-amz-date": stamp}
    names = ";".join(sorted(signed))
    canonical = "\n".join([method, parts.path or "/", query,
                           "".join("%s:%s\n" % (k, signed[k]) for k in sorted(signed)), names, empty])
    scope = "%s/%s/s3/aws4_request" % (day, region)
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _sign(_sign(_sign(_sign(("AWS4" + secret).encode(), day), region), "s3"), "aws4_request")
    sig = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    return {"x-amz-content-sha256": empty, "x-amz-date": stamp,
            "Authorization": "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
                access, scope, names, sig)}


class S3:
    def __init__(self, ctx, http):
        self.ctx, self.http = ctx, http
        endpoint = tmpl(ctx.get("endpoint") or "https://{bucket}.s3.{region}.amazonaws.com", ctx).rstrip("/")
        has_bucket = "{bucket}" in (ctx.get("endpoint") or "{bucket}")
        self.root = endpoint if has_bucket else endpoint + "/" + quote(ctx["bucket"], safe="")

    def get(self, key="", query=None):
        qs = "&".join("%s=%s" % (quote(k, safe=""), quote(str(v), safe="")) for k, v in sorted((query or {}).items()))
        url = self.root + "/" + quote(key, safe="/~")
        headers = s3_headers("GET", url, qs, self.ctx["region"], self.ctx["access_key_id"],
                             self.ctx["secret_access_key"])
        return self.http.call("GET", url + ("?" + qs if qs else ""), headers=headers)

    def list(self, prefix):
        # shortcut: lists the whole prefix at each poll, use date-based prefixes above about 1 million objects
        from defusedxml import ElementTree

        token = None
        while True:
            query = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
            if token:
                query["continuation-token"] = token
            root = ElementTree.fromstring(self.get("", query).content)
            ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
            for item in root.iter(ns + "Contents"):
                yield item.findtext(ns + "Key"), parse_ts(item.findtext(ns + "LastModified")), int(
                    item.findtext(ns + "Size") or 0)
            token = root.findtext(ns + "NextContinuationToken")
            if root.findtext(ns + "IsTruncated") != "true" or not token:
                return


def parse_object(data, fmt="auto"):
    """Yield records from an object: gzip or plain; JSON lines, JSON array, {"Records": []}, CSV or text lines.
    Line formats are read as a stream, so that a large object does not fill the memory."""
    raw = io.BytesIO(data)
    if data[:2] == b"\x1f\x8b":
        raw = io.BufferedReader(gzip.GzipFile(fileobj=raw), 1 << 20)
    text = io.TextIOWrapper(raw, "utf-8-sig", "replace", newline="" if fmt == "csv" else None)
    if fmt == "csv":
        for row in csv.DictReader(text):
            yield {k: v for k, v in row.items() if k and v not in (None, "")}
        return
    if fmt == "text":
        for line in text:
            if line.strip():
                yield line.rstrip("\n")
        return
    first, second = "", ""
    for line in text:
        if line.strip():
            first, second = (first, line) if first else (line, "")
            if second:
                break
    try:
        head = json.loads(first) if first else None
        lines = bool(second)
    except ValueError:
        head, lines = None, second and first.lstrip()[:1] not in "[{"
    if not first:
        return
    if not lines:
        whole = head
        if head is None:
            body = first + second + text.read()
            try:
                whole = json.loads(body)
            except ValueError:
                whole = [ln for ln in body.split("\n") if ln.strip()]
        if isinstance(whole, dict):
            for name in ("Records", "records", "events"):
                if isinstance(whole.get(name), list):
                    whole = whole[name]
                    break
        for rec in whole if isinstance(whole, list) else [whole]:
            yield rec
        return
    for line in itertools.chain((first, second), text):
        if line.strip():
            try:
                yield json.loads(line)
            except ValueError:
                yield line.rstrip("\n")


def _s3(spec, ctx, state, http, emit, save, now):
    s3, count = S3(ctx, http), 0
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 0)
    objects = sorted((o for o in s3.list(ctx.get("prefix") or "") if o[2] and o[1]), key=lambda o: (o[1], o[0]))
    for key, modified, _size in objects:
        # The key alone is not enough: a daily report is rewritten under the same name.
        if not win.is_new("%s@%s" % (key, modified), modified):
            continue
        try:
            for rec in parse_object(s3.get(key).content, spec.get("format", "auto")):
                stamp = parse_ts(dig(rec, spec["time"])) if spec.get("time") and isinstance(rec, dict) else None
                emit(rec, stamp)
                count += 1
        except (OSError, EOFError) as exc:
            if http.log:
                http.log.error("object %s skipped, not readable: %s", key, exc)
        win.commit()
        save()
    return count


ODATA_LABEL = "@OData.Community.Display.V1.FormattedValue"


def odata_clean(rec):
    """Short names for the labels of Dataverse, dates of OData version 2 as ISO 8601."""
    out = {}
    for k, v in rec.items():
        if k.endswith(ODATA_LABEL):
            out[k[: -len(ODATA_LABEL)].strip("_") + "_label"] = v
        elif "@" not in k and k != "__metadata" and not (isinstance(v, dict) and set(v) == {"__deferred"}):
            m = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", v) if isinstance(v, str) else None
            out[k] = fmt_ts(int(m[1]) / 1000, "iso") if m else v
    return out


def _odata_v2(spec, ctx, state, http, emit, save, now):
    """OData version 2, sorted by date: SAP Cloud Integration."""
    auth, count, size, col = Auth(spec, ctx, http), 0, spec.get("size", 500), spec["time"]
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 300)
    skip, floor = 0, fmt_ts(win.floor, "iso_nz")
    while True:
        params = {"$format": "json", "$orderby": col + " asc", "$top": size, "$skip": skip, "$filter": "%s ge datetime'%s'" % (col, floor)}
        recs = dig(http.json("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs()), "d.results") or []
        for rec in recs:
            rec = odata_clean(rec)
            stamp = parse_ts(rec.get(col)) or now
            if win.is_new(record_key(rec, spec.get("id")), stamp):
                emit(rec, stamp)
                count += 1
        win.commit()
        save()
        if len(recs) < size:
            return count
        skip += size


def _sap_btp(spec, ctx, state, http, emit, save, now):
    """Audit log of SAP BTP: a time window, then chunks that follow the handle given in the Paging header."""
    auth, count = Auth(spec, ctx, http), 0
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 900)
    params = {"time_from": fmt_ts(win.floor, "iso_nz"), "time_to": fmt_ts(now, "iso_nz")}
    try:
        for _ in range(MAX_PAGES):
            resp = http.call("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs())
            for rec in resp.json() if resp.content else []:
                stamp = parse_ts(rec.get("time")) or now
                if isinstance(rec.get("message"), str):
                    try:
                        rec["message"] = json.loads(rec["message"])
                    except ValueError:
                        pass
                if win.is_new(record_key(rec, "message_uuid"), stamp):
                    emit(rec, stamp)
                    count += 1
            m = re.search(r"handle=([^;,\s]+)", resp.headers.get("Paging") or "")
            if not m or m[1] == params.get("handle"):
                break
            params = {"handle": m[1]}
    except Exception:
        win.commit(advance=False)
        save()
        raise
    win.commit()
    save()
    return count


def oauth1(method, url, query, ctx, nonce=None, stamp=None):
    """Authorization header of NetSuite token-based authentication (OAuth 1.0, HMAC-SHA256)."""
    enc = lambda v: quote(str(v), safe="~")
    p = {"oauth_consumer_key": ctx["consumer_key"], "oauth_token": ctx["token_id"], "oauth_signature_method": "HMAC-SHA256", "oauth_version": "1.0",
         "oauth_timestamp": str(int(time.time()) if stamp is None else stamp), "oauth_nonce": nonce or "%032x" % random.SystemRandom().getrandbits(128)}
    pairs = "&".join("%s=%s" % kv for kv in sorted((enc(k), enc(v)) for k, v in list(p.items()) + list(query.items())))
    key = enc(ctx["consumer_secret"]) + "&" + enc(ctx["token_secret"])
    sig = hmac.new(key.encode(), "&".join([method, enc(url), enc(pairs)]).encode(), hashlib.sha256).digest()
    p["oauth_signature"] = base64.b64encode(sig).decode()
    realm = ctx["account_id"].upper().replace("-", "_")
    return 'OAuth realm="%s", ' % realm + ", ".join('%s="%s"' % (k, enc(v)) for k, v in sorted(p.items()))


def _suiteql(spec, ctx, state, http, emit, save, now):
    """One SuiteQL table of NetSuite, read by date. The dates follow the time zone of the integration user."""
    count, size, offset = 0, spec.get("size", 1000), 0
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 900)
    zone = ctx.get("utc_offset") or "+00:00"
    m = re.fullmatch(r"([+-])(\d\d):(\d\d)", zone)
    if not m:
        raise ApiError("The time zone must look like +00:00 or -08:00")
    shift = (int(m[2]) * 3600 + int(m[3]) * 60) * (1 if m[1] == "+" else -1)
    # Table and columns come from the add-on, the date is formatted here: no user text reaches the query.
    query = "SELECT %s FROM %s WHERE Date >= TO_DATE('%s','YYYY-MM-DD HH24:MI:SS') ORDER BY Date ASC" % (spec["columns"], spec["table"], fmt_ts(win.floor + shift, "sql"))
    url = tmpl(spec["url"], ctx)
    while True:
        params = {"limit": size, "offset": offset}
        headers = {"Authorization": oauth1("POST", url, params, ctx), "Prefer": "transient", "Accept": "application/json"}
        body = http.json("POST", url, params=params, headers=headers, json={"q": query}) or {}
        for rec in body.get("items") or []:
            rec = {k: v for k, v in rec.items() if k != "links"}
            if rec.get("event_time"):
                rec["event_time"] += zone
            stamp = parse_ts(rec.get("event_time")) or now
            if win.is_new(record_key(rec, None), stamp):
                emit(rec, stamp)
                count += 1
        win.commit()
        save()
        if not body.get("hasMore"):
            return count
        offset += size


def _fusion_audit(spec, ctx, state, http, emit, save, now):
    """Audit history of Oracle Fusion Cloud Applications, for each product. The API reads one month at most."""
    auth, count, size = Auth(spec, ctx, http), 0, spec.get("size", 500)
    failed = []
    for product in [p.strip() for p in (ctx.get("products") or "OPSS").split(",") if p.strip()]:
        part = state.setdefault("products", {}).setdefault(product, {})
        win = Window(part, now - min(int(ctx.get("lookback_hours", 24)), 700) * 3600, 900)
        page = 1
        try:
            while True:
                body = http.json("POST", tmpl(spec["url"], ctx), json={"fromDate": fmt_ts(win.floor, "sql"), "toDate": fmt_ts(now, "sql"), "product": product, "attributeDetailMode": "true", "pageNumber": page, "pageSize": size}, **auth.kwargs()) or {}
                if str(body.get("status", "SUCCESS")).upper() != "SUCCESS":
                    raise ApiError("Oracle Fusion refused the audit report of %s" % product)
                recs = body.get("auditData") or []
                for rec in recs:
                    stamp = parse_ts(rec.get("date")) or now
                    if win.is_new(record_key(rec, None), stamp):
                        emit(dict(rec, product=product), stamp)
                        count += 1
                if len(recs) < size:
                    break
                page += 1
        except ApiError as exc:  # one product without rights must not stop the others
            win.commit(advance=False)
            save()
            failed.append(exc)
            continue
        win.commit()
        save()
    if failed:
        raise failed[0]
    return count


def _odoo(spec, ctx, state, http, emit, save, now):
    """Odoo external API (JSON-RPC), read by increasing identifier."""
    count, size, url = 0, spec.get("size", 500), ctx["url"].rstrip("/") + "/jsonrpc"

    def rpc(service, method, *args):
        body = http.json("POST", url, json={"jsonrpc": "2.0", "method": "call", "id": 1, "params": {"service": service, "method": method, "args": list(args)}}) or {}
        if body.get("error"):
            raise ApiError("Odoo: %s" % str(dig(body, "error.data.message") or dig(body, "error.message"))[:200])
        return body.get("result")

    uid = rpc("common", "authenticate", ctx["database"], ctx["username"], ctx["api_key"], {})
    if not uid:
        raise ApiError("Odoo refused the user or the API key", 401)
    while True:
        if state.get("last_id"):
            domain = [["id", ">", state["last_id"]]]
        else:
            domain = [[spec["time"], ">=", fmt_ts(now - int(ctx.get("lookback_hours", 24)) * 3600, "sql")]]
        rows = rpc("object", "execute_kw", ctx["database"], uid, ctx["api_key"], spec["model"], "search_read", [domain], {"fields": spec["fields"], "limit": size, "order": "id asc"}) or []
        for rec in rows:
            out = {"model_read": spec["model"]}
            for k, v in rec.items():
                if isinstance(v, list) and len(v) == 2 and isinstance(v[0], int) and isinstance(v[1], str):
                    out[k + "_id" if not k.endswith("_id") else k], out[re.sub("_id$", "", k) + "_name"] = v  # many2one: id and name
                elif v is not False or k in spec.get("flags", ()):
                    out[k] = v
            emit(out, parse_ts(rec.get(spec["time"])) or now)
            count += 1
            state["last_id"] = max(state.get("last_id") or 0, rec["id"])
        save()
        if len(rows) < size:
            return count


def _dolibarr(spec, ctx, state, http, emit, save, now):
    """Agenda events of Dolibarr, read by increasing identifier. The API answers 404 when nothing matches."""
    auth, count, size = Auth(spec, ctx, http), 0, spec.get("size", 100)
    while True:
        last = state.get("last_id")
        params = {"sortfield": "t.id", "sortorder": "ASC", "limit": size, "page": 0,
                  "sqlfilters": "(t.id:>:%d)" % last if last else "(t.datec:>=:'%s')" % fmt_ts(now - int(ctx.get("lookback_hours", 24)) * 3600, "sql")}
        try:
            rows = http.json("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs()) or []
        except ApiError as exc:
            if exc.status != 404:
                raise
            rows = []
        for rec in rows:
            emit({k: v for k, v in rec.items() if v not in (None, "", [], {})}, parse_ts(rec.get(spec["time"])) or now)
            count += 1
            state["last_id"] = max(int(state.get("last_id") or 0), int(rec["id"]))
        save()
        if len(rows) < size:
            return count


def _snapshot(spec, ctx, state, http, emit, save, now):
    """The state now: every record of one answer, at each poll."""
    kw = {"headers": {"Accept": "application/json"}}
    if ctx.get("api_key"):
        kw["headers"]["Authorization"] = "ApiKey " + ctx["api_key"]
    elif ctx.get("username"):
        kw["auth"] = (ctx["username"], ctx.get("password") or "")
    if ctx.get("ca_file"):
        kw["verify"] = ctx["ca_file"]
    body = http.json("GET", tmpl(spec["url"], ctx), params=spec.get("params"), **kw)
    recs = body if isinstance(body, list) else [body] if body else []
    for rec in recs:
        emit(dict(rec, collected_at=fmt_ts(now, "iso")), now)
    state["last_run"] = now
    save()
    return len(recs)


def soap_items(text, method):
    """Records of a SAPControl answer: one for each item, or one for the whole answer when it holds no list."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ApiError("SAPControl sent an XML document type, refused")
    name = lambda e: e.tag.rsplit("}", 1)[-1]
    flat = lambda e: {name(c).lower().replace("-", "_"): c.text.strip() for c in e if c.text and c.text.strip()}
    from defusedxml import ElementTree

    root = ElementTree.fromstring(text)
    body = next((e for e in root.iter() if name(e) == method + "Response"), None)
    if body is None:
        raise ApiError("SAPControl gave no answer to %s" % method)
    items = [flat(e) for e in body.iter() if name(e) == "item"]
    return items or ([flat(body)] if len(body) and flat(body) else [])


def _sap_open(ctx, http):
    """Client of the SAPControl web service, and the names that say where the data comes from."""
    kw = {"auth": (ctx["username"], ctx.get("password") or "")} if ctx.get("username") else {}
    if ctx.get("ca_file"):
        kw["verify"] = ctx["ca_file"]

    def ask(method):
        xml = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
               '<n:%s xmlns:n="urn:SAPControl"/></s:Body></s:Envelope>' % method)
        resp = http.call("POST", ctx["url"].rstrip("/") + "/", data=xml.encode(), headers={"Content-Type": "text/xml; charset=UTF-8", "SOAPAction": '""'}, **kw)
        return soap_items(resp.text, method)

    props = {p.get("property"): p.get("value") for p in ask("GetInstanceProperties")}
    base = {"sid": props.get("SAPSYSTEMNAME"), "instance": props.get("INSTANCE_NAME"), "instance_number": props.get("SAPSYSTEM"), "sap_host": props.get("SAPLOCALHOST")}
    return ask, {k: v for k, v in base.items() if v}


def _sapcontrol(spec, ctx, state, http, emit, save, now):
    """State of one SAP instance, from the web service of its start service (sapstartsrv)."""
    ask, base = _sap_open(ctx, http)
    rows = ask(spec["method_name"])
    for rec in rows:
        emit(dict(base, collected_at=fmt_ts(now, "iso"), **rec), now)
    state["last_run"] = now
    save()
    return len(rows)


def zone_shift(ctx):
    """Seconds between the local time of the source and UTC."""
    m = re.fullmatch(r"([+-])(\d\d):(\d\d)", ctx.get("utc_offset") or "+00:00")
    if not m:
        raise ApiError("The time zone must look like +00:00 or -08:00")
    return (int(m[2]) * 3600 + int(m[3]) * 60) * (1 if m[1] == "+" else -1)


def _abap_syslog(spec, ctx, state, http, emit, save, now):
    """System log of an ABAP instance (transaction SM21), read through SAPControl."""
    ask, base = _sap_open(ctx, http)
    count, shift = 0, zone_shift(ctx)
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 900)
    for rec in ask("ABAPReadSyslog"):
        local = parse_ts(re.sub(r"^(\d{4}) (\d\d) (\d\d) ", r"\1-\2-\3 ", rec.get("time") or ""))
        stamp = now if local is None else local - shift
        if win.is_new(record_key(rec, None), stamp):
            emit(dict(base, event_time=fmt_ts(stamp, "iso"), **{k: v for k, v in rec.items() if k != "time"}), stamp)
            count += 1
    win.commit()
    save()
    return count


def _k8s_events(spec, ctx, state, http, emit, save, now):
    """Events of the cluster. The same event comes back with a higher count each time it repeats."""
    auth, count, cursor = Auth(spec, ctx, http), 0, None
    win = Window(state, now - int(ctx.get("lookback_hours", 24)) * 3600, 7200)
    while True:
        params = {"limit": spec.get("size", 500)}
        if cursor:
            params["continue"] = cursor
        body = http.json("GET", tmpl(spec["url"], ctx), params=params, **auth.kwargs()) or {}
        for rec in body.get("items") or []:
            meta = rec.get("metadata") or {}
            meta.pop("managedFields", None)
            rec["event_time"] = rec.get("lastTimestamp") or dig(rec, "series.lastObservedTime") or rec.get("eventTime") or meta.get("creationTimestamp")
            stamp = parse_ts(rec["event_time"]) or now
            if win.is_new("%s-%s" % (meta.get("uid"), rec.get("count") or dig(rec, "series.count") or 1), stamp):
                emit(rec, stamp)
                count += 1
        cursor = dig(body, "metadata.continue")
        if not cursor:
            break
    win.commit()
    save()
    return count


PAGING = {"none": {}, "page": {"type": "page"}, "offset": {"type": "offset"}, "cursor": {"type": "cursor"}, "url": {"type": "url"}}


def rest_spec(ctx):
    """Turns the form of an input into the description that the collector reads."""
    kind = ctx.get("auth_type") or "none"
    spec = {"url": ctx["url"].rstrip("/") + "/" + (ctx.get("endpoint") or "").lstrip("/"), "method": ctx.get("method") or "GET", "records": (ctx.get("records") or "").strip(), "id": ctx.get("id_field") or None,
            "time": ctx.get("time_field") or "_no_time_", "order": ctx.get("order") or "", "headers": {}}
    if any(c in spec["url"] for c in "{}"):
        raise ApiError("Braces are not allowed in the address")
    if kind == "bearer":
        spec["headers"] = {"Authorization": "Bearer {secret}"}
    elif kind == "header":
        if not re.fullmatch(r"[A-Za-z0-9-]{1,100}", ctx.get("header_name") or ""):
            raise ApiError("Give the name of the header in the account")
        spec["headers"] = {ctx["header_name"]: "{secret}"}
    elif kind == "basic":
        spec["basic"] = ["username", "secret"]
    elif kind == "oauth2":
        spec["token"] = {"url": "{oauth_url}", "basic": ["username", "secret"], "data": {"grant_type": "client_credentials", "scope": "{scope}"}, "field": "access_token"}
        spec["headers"] = {"Authorization": "Bearer {token}"}
    try:
        params = json.loads(ctx.get("params") or "{}")
    except ValueError:
        raise ApiError("Parameters is not valid JSON")
    if not isinstance(params, dict):
        raise ApiError("Parameters must be a JSON object")
    spec["params"] = params
    if spec["method"] == "POST":
        spec["send"] = "json"
    if ctx.get("start_param"):
        spec["start"] = (ctx["start_param"], ctx.get("start_format") or "iso")
    page = dict(PAGING.get(ctx.get("paging") or "none", {}))
    if page:
        size = int(ctx.get("page_size") or 100)
        page.update(size=size, param=ctx.get("page_param") or {"page": "page", "offset": "offset", "cursor": "cursor"}.get(page["type"]), path=ctx.get("next_path") or "next")
        if ctx.get("size_param"):
            page["size_param"] = ctx["size_param"]
        spec["page"] = page
    return spec


def _rest(spec, ctx, state, http, emit, save, now):
    """Any JSON API, described in the form of the input."""
    ctx = {k: ("" if v is None else v) for k, v in ctx.items()}
    literal = rest_spec(ctx)

    def send(rec, stamp):
        emit(rec if isinstance(rec, dict) else {"value": rec}, stamp)

    return _pull(literal, ctx, state, http, send, save, now)


def _mqtt(spec, ctx, state, http, emit, save, now):
    """Messages of an MQTT broker. The broker keeps them between two polls (persistent session, quality of service 1)."""
    import queue
    import ssl
    import paho.mqtt.client as mqtt

    parts = urlsplit(ctx["broker"].strip())
    if parts.scheme not in ("mqtts", "wss") and http.require_https:
        raise ApiError("Only mqtts:// and wss:// addresses are allowed")
    inbox, failed = queue.Queue(maxsize=20000), []
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=ctx["client_name"], clean_session=False, manual_ack=True, transport="websockets" if parts.scheme in ("wss", "ws") else "tcp")
    if ctx.get("username"):
        client.username_pw_set(ctx["username"], ctx.get("password") or None)
    if parts.scheme in ("mqtts", "wss"):
        client.tls_set(ca_certs=ctx.get("ca_file") or None, cert_reqs=ssl.CERT_REQUIRED)
    if parts.scheme in ("wss", "ws") and parts.path:
        client.ws_set_options(path=parts.path)
    proxy = http.session.proxies.get("https")
    if proxy:
        import socks
        from urllib.parse import unquote
        p = urlsplit(proxy)
        client.proxy_set(proxy_type=socks.HTTP if p.scheme.startswith("http") else socks.SOCKS5, proxy_addr=p.hostname, proxy_port=p.port, proxy_rdns=p.scheme != "socks5",
                         proxy_username=unquote(p.username) if p.username else None, proxy_password=unquote(p.password) if p.password else None)

    def on_connect(c, _u, _f, reason, _p):
        if reason.is_failure:
            failed.append(str(reason))
        else:
            c.subscribe([(t.strip(), 1) for t in ctx["topics"].split(",") if t.strip()])

    client.on_connect = on_connect
    client.on_message = lambda c, _u, m: inbox.put(m)
    try:
        client.connect(parts.hostname, parts.port or (8883 if parts.scheme == "mqtts" else 443), keepalive=60)
    except (OSError, ValueError) as exc:
        raise ApiError("MQTT: %s" % type(exc).__name__)
    count, end = 0, time.time() + min(max(int(ctx.get("listen_seconds") or 45), 1), 3000)
    client.loop_start()
    try:
        while time.time() < end and not failed:
            try:
                msg = inbox.get(timeout=0.5)
            except queue.Empty:
                continue
            text = msg.payload.decode("utf-8", "replace")
            try:
                value = json.loads(text)
            except ValueError:
                value = text
            stamp = time.time()
            emit({"received": fmt_ts(stamp, "iso"), "topic": msg.topic, "qos": msg.qos, "retained": bool(msg.retain), "message": value}, stamp)
            count += 1
            if msg.qos and not msg.retain:
                save()  # the event is written first, then the broker may forget the message
                client.ack(msg.mid, msg.qos)
    finally:
        client.disconnect()
        client.loop_stop()
    if failed:
        raise ApiError("MQTT: the broker refused the connection: %s" % failed[0])
    save()
    return count


AWS_SCHEME = "https://"


def aws_headers(service, target, body, region, ctx, host, now=None):
    """Signature Version 4 for a JSON call."""
    stamp = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(body).hexdigest()
    signed = {"content-type": "application/x-amz-json-" + ("1.0" if service == "cloudcontrolapi" else "1.1"), "host": host, "x-amz-date": stamp, "x-amz-target": target}
    if ctx.get("session_token"):
        signed["x-amz-security-token"] = ctx["session_token"]
    names = ";".join(sorted(signed))
    canonical = "\n".join(["POST", "/", "", "".join("%s:%s\n" % (k, signed[k]) for k in sorted(signed)), names, digest])
    scope = "%s/%s/%s/aws4_request" % (stamp[:8], region, service)
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _sign(_sign(_sign(_sign(("AWS4" + ctx["secret_access_key"]).encode(), stamp[:8]), region), service), "aws4_request")
    out = {k: v for k, v in signed.items() if k != "host"}
    out["Authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (ctx["access_key_id"], scope, names, hmac.new(key, text.encode(), hashlib.sha256).hexdigest())
    return out


def aws_call(ctx, http, service, target, region, payload):
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
        raise ApiError("Unexpected region name")
    host = "%s.%s.amazonaws.com%s" % (service, region, ".cn" if region.startswith("cn-") else "")
    body = json.dumps(payload).encode()
    url = AWS_SCHEME + host + "/"
    return http.json("POST", url, data=body, headers=aws_headers(service, target, body, region, ctx, host)) or {}


def aws_resources(ctx, http, region, kind, limit=100000):
    """Every resource of one type, with AWS Cloud Control. Read only."""
    if not re.fullmatch(r"[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+", kind):
        raise ApiError("A resource type looks like AWS::EC2::Instance")
    token, sent = None, 0
    while True:
        page = aws_call(ctx, http, "cloudcontrolapi", "CloudApiService.ListResources", region, {"TypeName": kind, "MaxResults": 100, **({"NextToken": token} if token else {})})
        for d in page.get("ResourceDescriptions") or []:
            try:
                props = json.loads(d.get("Properties") or "{}")
            except ValueError:
                props = {}
            yield {"region": region, "resource_type": kind, "identifier": d.get("Identifier"), "properties": props}
            sent += 1
            if sent >= limit:
                return
        token = page.get("NextToken")
        if not token:
            return


def aws_logs(ctx, http, region, group, pattern="", start=0, end=0, limit=100000):
    """Events of one CloudWatch log group. Read only."""
    if not re.fullmatch(r"[A-Za-z0-9_./#-]{1,512}", group):
        raise ApiError("Unexpected log group name")
    token, sent = None, 0
    base = {"logGroupName": group, "limit": min(10000, limit)}
    if pattern:
        base["filterPattern"] = pattern
    if start:
        base["startTime"] = int(start * 1000)
    if end:
        base["endTime"] = int(end * 1000)
    while True:
        page = aws_call(ctx, http, "logs", "Logs_20140328.FilterLogEvents", region, dict(base, **({"nextToken": token} if token else {})))
        for e in page.get("events") or []:
            yield {"region": region, "log_group": group, "log_stream": e.get("logStreamName"), "time": e.get("timestamp"), "message": e.get("message")}
            sent += 1
            if sent >= limit:
                return
        token = page.get("nextToken")
        if not token:
            return


def _aws_inventory(spec, ctx, state, http, emit, save, now):
    count = 0
    for region in [r.strip() for r in ctx["regions"].split(",") if r.strip()]:
        for kind in [k.strip() for k in ctx["resource_types"].split(",") if k.strip()]:
            for rec in aws_resources(ctx, http, region, kind):
                emit(dict(rec, collected_at=fmt_ts(now, "iso")), now)
                count += 1
    state["last_run"] = now
    save()
    return count


def _axl(spec, ctx, state, http, emit, save, now):
    """Phones and their owners, from the administration web service (AXL) of Cisco Unified Communications Manager."""
    from defusedxml import ElementTree

    version, size, first, count = ctx.get("axl_version") or "14.0", spec.get("size", 1000), 0, 0
    if not re.fullmatch(r"\d{1,2}\.\d", version):
        raise ApiError("The version looks like 14.0")
    kw = {"auth": (ctx["username"], ctx["password"])}
    if ctx.get("ca_file"):
        kw["verify"] = ctx["ca_file"]
    name = lambda e: e.tag.rsplit("}", 1)[-1]
    while True:
        xml = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><n:listPhone xmlns:n="http://www.cisco.com/AXL/API/%s">'
               '<searchCriteria><name>%%</name></searchCriteria><returnedTags><name/><description/><model/><protocol/><devicePoolName/><locationName/><ownerUserName/><securityProfileName/></returnedTags>'
               '<skip>%d</skip><first>%d</first></n:listPhone></s:Body></s:Envelope>' % (version, first, size))
        resp = http.call("POST", ctx["url"].rstrip("/") + "/axl/", data=xml.encode(), headers={"Content-Type": "text/xml; charset=UTF-8", "SOAPAction": '"CUCM:DB ver=%s listPhone"' % version}, **kw)
        phones = [e for e in ElementTree.fromstring(resp.content).iter() if name(e) == "phone"]
        for e in phones:
            emit(dict({re.sub(r"(?<!^)(?=[A-Z])", "_", name(c)).lower(): c.text.strip() for c in e if c.text and c.text.strip()}, collected_at=fmt_ts(now, "iso")), now)
        count += len(phones)
        first += size
        if len(phones) < size:
            break
    state["last_run"] = now
    save()
    return count


VOLATILE = ("lastUpdated", "lastUpdatedBy", "overMTSLimit", "status")


def _config_snapshot(spec, ctx, state, http, emit, save, now):
    """Reads every object of one kind, and sends only those that changed, were created or were deleted."""
    auth, count, size, seen = Auth(spec, ctx, http), 0, spec.get("size", 100), {}
    known, offset = state.get("hashes", {}), 0
    url = tmpl(spec["url"], ctx)
    while True:
        body = http.json("GET", url, params={"limit": size, "offset": offset}, **auth.kwargs()) or {}
        recs = body.get("results") or []
        for rec in recs:
            config = {k: v for k, v in rec.items() if k not in VOLATILE}
            digest = hashlib.sha1(json.dumps(config, sort_keys=True).encode()).hexdigest()[:16]
            oid = str(rec.get("id"))
            if oid in seen:
                continue
            seen[oid] = digest
            if known.get(oid) != digest:
                emit({"time": fmt_ts(now, "iso"), "kind": spec["kind"], "id": oid, "name": rec.get("name"), "change": "updated" if oid in known else "created" if known else "first copy",
                      "updated_by": rec.get("lastUpdatedBy"), "updated": rec.get("lastUpdated"), "hash": digest, "config": config}, now)
                count += 1
        offset += len(recs)
        if not recs or offset >= int(body.get("count") or 0):
            break
    if known and not seen:
        raise ApiError("The service returned no %s at all: nothing is marked as deleted" % spec["kind"])
    for oid in set(known) - set(seen):
        emit({"time": fmt_ts(now, "iso"), "kind": spec["kind"], "id": oid, "change": "deleted"}, now)
        count += 1
    state["hashes"] = seen
    save()
    return count


HANDLERS = {"id_stream": _id_stream, "day_stream": _day_stream, "thor": _thor, "greenhouse": _greenhouse,
            "smartsheet": _smartsheet, "metabase": _metabase, "s3": _s3, "config_snapshot": _config_snapshot,
            "odata_v2": _odata_v2, "sap_btp": _sap_btp, "suiteql": _suiteql, "fusion_audit": _fusion_audit, "odoo": _odoo, "dolibarr": _dolibarr, "sapcontrol": _sapcontrol, "snapshot": _snapshot,
            "abap_syslog": _abap_syslog, "k8s_events": _k8s_events, "rest": _rest, "mqtt": _mqtt, "aws_inventory": _aws_inventory, "axl": _axl}  # _o11y_config
