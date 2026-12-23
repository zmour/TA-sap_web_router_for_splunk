"""Links the collection engine to Splunk: account, proxy, log level, checkpoint and event writer."""
import json
import logging
import re
import traceback

import import_declare_test  # noqa: F401  adds the lib folder of the add-on to the path
from solnlib import conf_manager, log
from solnlib.modular_input import checkpointer
from urllib.parse import quote
from xml.sax.saxutils import escape

import ta_core
from ta_spec import ADDON, ROOT, STREAMS

ACCOUNT_CONF = ROOT + "_account"
SETTINGS_CONF = ROOT + "_settings"


def _conf(session_key, name):
    realm = "__REST_CREDENTIAL__#%s#configs/conf-%s" % (ADDON, name)
    return conf_manager.ConfManager(session_key, ADDON, realm=realm).get_conf(name, refresh=True)


def build_proxies(settings):
    """requests proxies from the Proxy tab. socks5h lets the proxy resolve the names."""
    if str(settings.get("proxy_enabled", "0")).lower() not in ("1", "true", "yes"):
        return {}
    host, port = settings.get("proxy_url"), settings.get("proxy_port")
    if not host or not port:
        raise ValueError("The proxy is enabled but its host or port is missing")
    kind = settings.get("proxy_type") or "http"
    if kind == "socks5" and str(settings.get("proxy_rdns", "0")).lower() in ("1", "true", "yes"):
        kind = "socks5h"
    login = ""
    if settings.get("proxy_username"):
        login = "%s:%s@" % (quote(settings["proxy_username"], safe=""), quote(settings.get("proxy_password") or "", safe=""))
    url = "%s://%s%s:%s" % (kind, login, host, port)
    return {"http": url, "https": url}


def strip_nulls(value):
    if isinstance(value, dict):
        return {k: strip_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [strip_nulls(v) for v in value if v is not None]
    return value


CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")  # not allowed in XML: one of them would stop the input


def event_xml(record, epoch, tail):
    """One event for Splunk. Written as text: three times faster than the event class of the Splunk library."""
    if isinstance(record, str):
        data = CONTROL.sub("", record)
    else:
        data = json.dumps(record, ensure_ascii=False)
        if ": null" in data or "[null" in data or ", null" in data:
            data = json.dumps(strip_nulls(record), ensure_ascii=False)
        data = CONTROL.sub("", data)
    stamp = "<time>%.3f</time>" % epoch if epoch else ""
    return "<event unbroken='1'>%s<data>%s</data>%s</event>\n" % (stamp, escape(data).encode("ascii", "xmlcharrefreplace").decode("ascii"), tail)


class _Raw:
    """What the event writer of the Splunk library expects, without its slow XML tree."""

    def __init__(self, text):
        self.text = text

    def write_to(self, stream):
        stream.write(self.text)


def validate_input(definition):
    interval = str(definition.parameters.get("interval", "300"))
    if interval.isdigit() and not 60 <= int(interval) <= 86400:
        raise ValueError("The interval must be between 60 and 86400 seconds")


def stream_events(inputs, event_writer, service):
    session_key = inputs.metadata["session_key"]
    stream = STREAMS[service]
    for full_name, item in inputs.inputs.items():
        name = full_name.split("/")[-1]
        logger = log.Logs().get_logger("%s_%s" % (ADDON.lower(), service))
        try:
            settings = conf_manager.ConfManager(
                session_key, ADDON, realm="__REST_CREDENTIAL__#%s#configs/conf-%s" % (ADDON, SETTINGS_CONF)
            ).get_conf(SETTINGS_CONF, refresh=True)
            logger.setLevel(_level(settings))
            account = _conf(session_key, ACCOUNT_CONF).get(item["account"])
            ctx = {k: v for k, v in account.items() if isinstance(v, str)}
            for key in ("url", "iam_url"):
                if ctx.get(key):
                    ctx[key] = ctx[key].strip().rstrip("/")
            ctx.update({k: v for k, v in item.items() if isinstance(v, str)})
            spec = dict(stream["spec"])
            http = ta_core.Http(proxies=build_proxies(_stanza(settings, "proxy")), log=logger)
            store = checkpointer.KVStoreCheckpointer(ROOT.lower() + "_checkpoints", session_key, ADDON)
            key = "%s_%s" % (service, name)
            state = store.get(key) or {}
            sourcetype = item.get("sourcetype") or stream["sourcetype"]

            fields = {"index": item.get("index", "default"), "sourcetype": sourcetype,
                      "source": "%s:%s" % (service, name), "host": _host(ctx)}
            tail = "".join("<%s>%s</%s>" % (k, escape(v), k) for k, v in fields.items() if v)

            def emit(record, epoch):
                event_writer.write_event(_Raw(event_xml(record, epoch, tail)))

            def save():
                event_writer._out.flush()  # the events leave before the position is saved: a crash loses nothing
                store.update(key, state)

            count = ta_core.collect(spec, ctx, state, http, emit, save)
            logger.info("input=%s sourcetype=%s events=%d", name, sourcetype, count)
        except Exception as exc:  # one failing input must not stop the others
            logger.error("input=%s error=%s", name, exc)
            logger.debug(traceback.format_exc())


def _host(ctx):
    return (ctx.get("url") or ctx.get("bucket") or "").split("://")[-1].split("/")[0] or None


def _stanza(conf, name):
    try:
        return conf.get(name)
    except Exception:  # the stanza does not exist until the tab is saved once
        return {}


def _level(settings):
    return getattr(logging, str(_stanza(settings, "logging").get("loglevel", "INFO")).upper(), logging.INFO)
