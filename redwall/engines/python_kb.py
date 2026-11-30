"""Knowledge base for the Python engine: sources, sinks, sanitizers, propagators.

Everything here is plain data so rules can be reviewed (and extended) without
reading the analyzer. Names are fully qualified after import-alias resolution,
e.g. ``from flask import redirect`` makes ``redirect(...)`` resolve to
``flask.redirect``.

*Sink kinds* name a vulnerability class. A sanitizer clears a value only for the
kinds it protects against: ``html.escape`` makes a value safe in an HTML page
(``xss``) but not in a shell command (``cmdi``). The special kind ``*`` means
"safe everywhere" (e.g. ``int(x)``).
"""

from __future__ import annotations

from typing import Dict, FrozenSet

ALL = "*"

# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------

REQUEST_ATTRS = {
    "args", "form", "values", "json", "cookies", "headers", "files", "data",
    "get_json", "get_data", "view_args", "query_string", "stream",
    "GET", "POST", "COOKIES", "FILES", "META", "body",
    "query_params", "path_params",
    # Phase 3 D7, PR-16: bottle (forms, query, params), aiohttp (query, match_info: the URL's path parameters),
    # Pyramid/WebOb and CherryPy (params).
    "forms", "query", "params", "match_info",
}
# FastAPI route parameters (phase 3 D6c). FastAPI validates and converts each parameter to its annotated type
# before the view runs (a request that does not convert gets a 422), so a parameter typed with one of these
# cannot carry text. Also when wrapped in Optional[...], a list or set of them, Annotated[...], a Literal or an
# Enum. Flask and Django do not do this: there the annotation is only a hint and the value is still text.
FASTAPI_VALIDATED_TYPES = frozenset({
    "int", "float", "bool", "complex", "decimal.Decimal", "uuid.UUID",
    "datetime.datetime", "datetime.date", "datetime.time", "datetime.timedelta",
    "ipaddress.IPv4Address", "ipaddress.IPv6Address", "ipaddress.IPv4Network", "ipaddress.IPv6Network",
    *(f"pydantic.{n}" for n in (
        "UUID1", "UUID3", "UUID4", "UUID5", "PositiveInt", "NegativeInt", "NonNegativeInt", "NonPositiveInt",
        "PositiveFloat", "NegativeFloat", "NonNegativeFloat", "NonPositiveFloat", "StrictInt", "StrictFloat",
        "StrictBool", "conint", "confloat", "condecimal", "PastDate", "FutureDate", "AwareDatetime",
        "NaiveDatetime", "PastDatetime", "FutureDatetime", "IPvAnyAddress", "IPvAnyNetwork")),
})
# Wrappers whose arguments are the parameter's type(s).
FASTAPI_TYPE_WRAPPERS = frozenset({"Optional", "Union", "List", "list", "Set", "set", "FrozenSet", "frozenset",
                                   "Tuple", "tuple", "Sequence", "Iterable"})
# The framework's own request object: not request data as a whole (``request.app``, ``request.state`` and
# ``request.url_for`` are the server's), but its fields in REQUEST_ATTRS are.
FASTAPI_REQUEST_TYPES = frozenset({
    "fastapi.Request", "fastapi.WebSocket", "fastapi.requests.Request", "fastapi.requests.HTTPConnection",
    "fastapi.websockets.WebSocket", "starlette.requests.Request", "starlette.requests.HTTPConnection",
    "starlette.websockets.WebSocket",
})
# Objects the framework creates on the server side.
FASTAPI_SERVER_TYPES = frozenset({
    "fastapi.Response", "fastapi.responses.Response", "starlette.responses.Response", "fastapi.BackgroundTasks",
    "starlette.background.BackgroundTasks", "fastapi.security.SecurityScopes",
})
# ``x = Depends(f)``: the value is what the dependency ``f`` returns (a database session, the logged-in user),
# not a parameter of the request.
FASTAPI_DEPENDS = frozenset({"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends",
                             "fastapi.params.Security"})
ENUM_BASES = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"})

SOURCE_CALLS = {"input", "raw_input"}
SOURCE_ATTRS = {"sys.argv", "sys.stdin"}
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}
# Decorators written as plain functions that make a route (phase 3 D7, PR-16): bottle's module-level
# ``@route('/x/<name>')`` and CherryPy's ``@cherrypy.expose``, whose method parameters are the query and form
# fields and the URL's path segments.
ROUTE_FUNCTIONS = frozenset({"bottle.route", "bottle.get", "bottle.post", "bottle.put", "bottle.patch",
                             "bottle.delete", "cherrypy.expose"})
# Request handler classes (phase 3 D7, PR-20). In a method of a class derived from an ``http.server`` handler,
# these attributes of ``self`` hold the client's request (``self.rfile`` is the request body).
HTTP_SERVER_HANDLER_BASES = frozenset({
    "http.server.BaseHTTPRequestHandler", "http.server.SimpleHTTPRequestHandler", "http.server.CGIHTTPRequestHandler",
})
HTTP_SERVER_HANDLER_ATTRS = frozenset({"path", "headers", "rfile", "requestline", "raw_requestline"})
# Tornado: these methods of ``self`` return query and form fields and cookies (not ``get_secure_cookie``: the
# server signs it), and the HTTP verb methods (``get(self, slug)``) receive the URL pattern's groups.
TORNADO_HANDLER_BASES = frozenset({"tornado.web.RequestHandler"})
TORNADO_ARGUMENT_METHODS = frozenset({
    "get_argument", "get_arguments", "get_query_argument", "get_query_arguments", "get_body_argument",
    "get_body_arguments", "get_cookie",
})
TORNADO_HANDLER_ATTRS = frozenset({"path_args", "path_kwargs"})
TORNADO_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})

# Django REST framework serializers (phase 3 D7, PR-25): DRF calls ``create(validated_data)``,
# ``update(instance, validated_data)``, ``validate(attrs)``, ``validate_<field>(value)`` and
# ``to_internal_value(data)`` with the request's data (checked for type, still the client's text), and
# ``self.initial_data`` / ``self.validated_data`` hold it.
DRF_SERIALIZER_BASES = frozenset({
    "rest_framework.serializers.Serializer", "rest_framework.serializers.ModelSerializer",
    "rest_framework.serializers.HyperlinkedModelSerializer", "rest_framework.serializers.ListSerializer",
    "rest_framework.serializers.BaseSerializer",
})
DRF_DATA_HOOKS = frozenset({"create", "update", "validate", "to_internal_value"})
DRF_SERIALIZER_ATTRS = frozenset({"initial_data", "validated_data"})

# gRPC: a method of a class derived from a generated ``*Servicer`` base, with the generated signature
# ``(self, request, context)``, is called by the gRPC server with a message from the network. The second
# parameter (``request`` or ``request_iterator`` for streaming calls) is request data.
GRPC_SERVICER_SUFFIX = "Servicer"
GRPC_CONTEXT_PARAM = "context"

# --------------------------------------------------------------------------
# Sanitizers (name -> sink kinds they clear)
# --------------------------------------------------------------------------

_HTML = frozenset({"xss"})
SANITIZERS: Dict[str, FrozenSet[str]] = {
    # Type conversions: the result cannot carry an injection payload.
    **{n: frozenset({ALL}) for n in (
        "int", "float", "bool", "len", "abs", "round", "ord", "hash", "id", "complex",
        "uuid.UUID", "ipaddress.ip_address", "ipaddress.ip_network",
        "datetime.date.fromisoformat", "datetime.datetime.fromisoformat",
    )},
    # HTML / XML escaping.
    **{n: _HTML for n in (
        "html.escape", "markupsafe.escape", "flask.escape", "jinja2.escape", "cgi.escape",
        "django.utils.html.escape", "django.utils.html.conditional_escape",
        "xml.sax.saxutils.escape", "xml.sax.saxutils.quoteattr", "bleach.clean",
        "werkzeug.utils.escape",
    )},
    # Shell quoting.
    "shlex.quote": frozenset({"cmdi"}),
    "pipes.quote": frozenset({"cmdi"}),
    "shlex.join": frozenset({"cmdi"}),
    # File names.
    "werkzeug.utils.secure_filename": frozenset({"path"}),
    "os.path.basename": frozenset({"path"}),
    # LDAP.
    "ldap3.utils.conv.escape_filter_chars": frozenset({"ldap"}),
    "ldap.filter.escape_filter_chars": frozenset({"ldap"}),
    "ldap.dn.escape_dn_chars": frozenset({"ldap"}),
    "ldap3.utils.dn.escape_rdn": frozenset({"ldap"}),
    # URLs.
    "urllib.parse.quote": frozenset({"xss", "path"}),
    "urllib.parse.quote_plus": frozenset({"xss", "path", "cmdi"}),
    "flask.url_for": frozenset({ALL}),
    "re.escape": frozenset({"regex"}),
}

# Last-component names that sanitize when nothing more specific is known
# (project helpers such as ``escape_for_html``).
SANITIZER_SUFFIXES: Dict[str, FrozenSet[str]] = {
    "secure_filename": frozenset({"path"}),
    "escape_filter_chars": frozenset({"ldap"}),
    "escape_dn_chars": frozenset({"ldap"}),
}


def name_sanitizer(name: str) -> FrozenSet[str]:
    """Heuristic sink kinds cleared by a function judged from its name alone."""
    last = name.rsplit(".", 1)[-1].lower()
    if last in SANITIZER_SUFFIXES:
        return SANITIZER_SUFFIXES[last]
    if "escape" in last and ("html" in last or "xml" in last or last == "escape"):
        return _HTML
    if last in ("quote", "shell_quote", "shellquote"):
        return frozenset({"cmdi"})
    return frozenset()


# Methods that return a bool / number / position, never an injectable string.
SCALAR_METHODS = {
    "startswith", "endswith", "isdigit", "isdecimal", "isnumeric", "isalpha", "isalnum",
    "isidentifier", "isascii", "isspace", "islower", "isupper", "istitle", "find", "rfind",
    "index", "rindex", "count", "__len__", "is_absolute", "is_relative_to",
}
STRING_BUILD_METHODS = {"format", "join", "replace", "format_map"}
# Pure ``str`` methods we can fold when receiver and arguments are constant.
FOLDABLE_STR_METHODS = {
    "lower", "upper", "strip", "lstrip", "rstrip", "startswith", "endswith", "find",
    "replace", "count", "isdigit", "isalnum", "isalpha", "title", "capitalize", "split",
    "join", "format", "encode", "decode", "casefold", "removeprefix", "removesuffix",
}

# Calls whose result does not carry the taint of their arguments (sinks that
# return file handles, rendered templates, HTTP responses ...).
NON_PROPAGATING = {
    "open", "io.open", "codecs.open", "os.open", "os.path.exists", "os.path.isfile",
    "os.path.isdir", "os.listdir", "flask.render_template", "flask.render_template_string",
    "render_template", "flask.jsonify", "jsonify", "json.dumps", "flask.Markup",
    "markupsafe.Markup", "jinja2.Markup", "Markup", "isinstance", "hasattr", "callable",
    "type", "hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.new",
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.Popen",
    "os.system", "eval", "exec", "compile",
    "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell",
    "asyncio.create_subprocess_exec", "asyncio.subprocess.create_subprocess_exec",
}
# Pure data transformations: constant in, constant out.
PURE_PREFIXES = ("base64.", "binascii.", "codecs.encode", "codecs.decode", "urllib.parse.", "zlib.",
                 "html.unescape", "json.loads", "string.", "textwrap.", "unicodedata.")

NON_PROPAGATING_PREFIXES = ("requests.", "httpx.", "urllib.request.", "hashlib.", "secrets.", "random.")

# --------------------------------------------------------------------------
# Sinks
# --------------------------------------------------------------------------

SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
# SQLAlchemy column operators (phase 3 D7): ``Tool.team_id.in_(teams)`` or ``Tool.name.ilike(f"%{q}%")`` make a
# statement where the value is a bound parameter, sent apart from the SQL text. Request data passed here cannot
# change the query. ``text()``, ``literal_column()`` and query strings stay SQL text. ``contains`` (PR-12) is also a
# pandas method (``df.name.str.contains(q)``), which returns a mask; the object it is called on keeps its flow.
# ``match`` is left out: ``re.match(p, q).group(1)`` returns part of ``q``. (``startswith``/``endswith`` already
# give a bool.)
SQL_BOUND_METHODS = frozenset({
    "in_", "not_in", "notin_", "like", "ilike", "notlike", "notilike", "not_like", "not_ilike", "between",
    "is_", "is_not", "isnot", "is_distinct_from", "isnot_distinct_from", "icontains", "istartswith", "iendswith",
    "regexp_match", "any_", "all_", "contains",
})
# SQLAlchemy functions whose arguments are bound parameters: ``func.lower(q)``, ``literal(q)``, ``bindparam("q", q)``.
SQL_BOUND_FUNCS = frozenset({"sqlalchemy.literal", "sqlalchemy.bindparam", "sqlalchemy.sql.literal",
                             "sqlalchemy.sql.bindparam", "sqlalchemy.sql.expression.literal",
                             "sqlalchemy.sql.expression.bindparam"})
SQL_BOUND_PREFIXES = ("sqlalchemy.func.", "sqlalchemy.sql.func.", "sqlalchemy.sql.functions.func.")

# ORM reads (phase 3 D6d). ``Model.objects.filter(name=x).first()`` or ``Model.query.filter_by(id=x).first()``
# uses the request value to choose which row to read; the row's fields come from the database, not from the
# request. The result is "unknown" (not request data). Stored data that a user wrote earlier is a separate,
# second-order flow that this rule does not model.
ORM_READ_METHODS = frozenset({
    "filter", "filter_by", "exclude", "get", "get_or_404", "first", "first_or_404", "one", "one_or_none",
    "one_or_404", "all", "last", "values", "values_list", "only", "defer", "order_by", "distinct",
    "select_related", "prefetch_related", "annotate", "limit", "offset", "where", "scalar", "scalars",
    "count", "exists", "latest", "earliest", "in_bulk", "iterator", "using", "with_entities", "options",
    "group_by", "having", "paginate", "join", "outerjoin", "execute_options", "exec",
    # Django's async query methods (phase 3 D7, PR-28).
    "aget", "afirst", "alast", "acount", "aexists", "aearliest", "alatest", "ain_bulk", "aaggregate", "acontains",
})
# Library helpers that read one row by a key.
ORM_READ_FUNCS = frozenset({"django.shortcuts.get_object_or_404", "django.shortcuts.get_list_or_404"})
SQL_FUNCS = {"sqlalchemy.text", "sqlalchemy.sql.text", "text"}
# MySQL string-literal escaping (phase 3 D6e). The result is safe for SQL only inside a quoted literal
# (``f"... where name = '{escaped}'"``); ``f"use {escaped}"`` or ``f"DROP USER {escaped}"`` stays injectable.
SQL_ESCAPE_FUNCS = frozenset({
    "MySQLdb.escape_string", "MySQLdb._mysql.escape_string", "_mysql.escape_string",
    "pymysql.escape_string", "pymysql.converters.escape_string",
})
SQL_ESCAPE_METHODS = frozenset({"escape_string"})  # connection.escape_string(s) (MySQLdb, PyMySQL)
CMD_FUNCS = {
    "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
    "os.spawnl", "os.spawnlp", "os.spawnv", "os.spawnvp", "os.execl", "os.execlp",
    "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput",
    # asyncio runs the string through the shell, like os.system (phase 3 D6).
    "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell",
}
# ``asyncio.create_subprocess_exec(program, *args)``: an argument list given as separate arguments, no shell.
EXEC_ARGV_FUNCS = {"asyncio.create_subprocess_exec", "asyncio.subprocess.create_subprocess_exec"}
SUBPROCESS_FUNCS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen",
}
# ``[shell, "-c", command]``: the element after the flag is interpreted as code.
SHELL_FLAGS = {"-c", "/c", "/C", "-Command", "-command"}
SHELL_BINARIES = {
    "sh", "bash", "zsh", "ksh", "dash", "csh", "tcsh", "fish", "busybox", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "python", "python3", "perl", "ruby", "node", "php",
}
CODE_FUNCS = {
    "eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile",
    # js2py runs JavaScript in Python and lets the script import Python modules (``pyimport os``), so the
    # script is Python code execution (phase 3 D6).
    "js2py.eval_js", "js2py.eval_js6",
}
DESER_FUNCS = {
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads",
    "dill.loads", "dill.load", "marshal.loads", "marshal.load", "shelve.open",
    "jsonpickle.decode", "pandas.read_pickle", "yaml.unsafe_load",
    "cloudpickle.loads", "cloudpickle.load",  # pickle's loader under another name (phase 3 D7, PR-23)
}
YAML_SAFE_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
SSTI_FUNCS = {"flask.render_template_string", "render_template_string", "jinja2.Template", "Template"}
MARKUP_FUNCS = {"markupsafe.Markup", "flask.Markup", "jinja2.Markup", "Markup"}
PATH_FUNCS = {
    "open", "io.open", "codecs.open", "os.open", "os.remove", "os.unlink", "os.rmdir",
    "os.listdir", "os.scandir", "os.stat", "os.mkdir", "os.makedirs", "os.rename", "os.replace",
    "os.path.exists", "os.path.lexists", "os.path.isfile", "os.path.isdir", "os.path.getsize",
    "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move",
    "shutil.copytree", "flask.send_file", "send_file",
    "fileinput.input", "tarfile.open", "zipfile.ZipFile",
    # Responses that send the file at a path (phase 3 D7, PR-19). Django's FileResponse takes an open file instead.
    "starlette.responses.FileResponse", "fastapi.responses.FileResponse", "aiohttp.web.FileResponse",
    "quart.send_file", "sanic.response.file", "sanic.response.file_stream",
    "cherrypy.lib.static.serve_file", "cherrypy.lib.static.serve_download",
}
# ``pathlib.Path(x)`` is not a sink: building a path object touches nothing. The file-system call made with it
# (``open(p)``, ``p.read_text()``, ``p.unlink()``) is the sink (phase 3 D7, PR-18); the path object keeps the
# taint of ``x`` until then.
# A file handle or HTTP response does not carry the taint of the path it was opened with.
NON_PROPAGATING |= PATH_FUNCS

# Methods that touch the file system when called on a (tainted) path object.
PATH_METHODS = {
    "exists", "is_file", "is_dir", "read_text", "read_bytes", "write_text", "write_bytes",
    "open", "unlink", "rmdir", "mkdir", "touch", "iterdir", "stat", "rename", "glob", "rglob",
}
# Path sinks that only test whether a path exists or read its metadata (size, type). They do not open,
# list, write, move or delete anything, so the most an attacker-controlled path gives is whether a file
# exists. Still reported (the flow is real); triage ranks them below the other path sinks.
PATH_METADATA_FUNCS = frozenset({
    "os.path.exists", "os.path.lexists", "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.stat",
})
PATH_METADATA_METHODS = frozenset({"exists", "is_file", "is_dir", "stat"})
assert PATH_METADATA_FUNCS <= PATH_FUNCS and PATH_METADATA_METHODS <= PATH_METHODS


def is_metadata_sink(sink: str) -> bool:
    """True for a sink label (as findings record it: ``os.path.exists()``, ``.is_file()``) that only tests
    existence or reads metadata."""
    if not sink.endswith("()"):
        return False
    name = sink[:-2]
    if name.startswith("."):  # a method called on a path object
        return name[1:] in PATH_METADATA_METHODS
    return name in PATH_METADATA_FUNCS


SSRF_PREFIXES = ("requests.", "httpx.", "urllib.request.urlopen", "urllib3.request")
# Under the ``requests.``/``httpx.`` prefixes only these send a request (phase 3 D8, PR-30). The rest of the two
# packages builds or parses values: ``httpx.URL(url)`` parses a URL (validators call it), ``httpx.Headers``,
# ``httpx.Timeout``, ``requests.utils.quote`` or an exception class send nothing. ``requests.Request`` is kept: the
# prepared request is sent later, where RedWall does not see the URL any more.
SSRF_LIBRARY_SENDERS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "stream",
                                  "Request"})


# SSRF guards on the address a host name resolves to (phase 3 D8, PR-33). ``ipaddress.ip_address(a).is_private``
# true means the request would reach an internal address: the check rejects it. ``is_global`` is the opposite.
IP_CLASS_REJECT = frozenset({"is_private", "is_loopback", "is_link_local", "is_reserved", "is_multicast",
                             "is_unspecified", "is_site_local"})
IP_CLASS_ACCEPT = frozenset({"is_global"})
# getaddrinfo() returns at least one address or raises: a loop over its result runs at least once.
DNS_RESOLVERS = frozenset({"socket.getaddrinfo", "socket.gethostbyname_ex"})


def is_ssrf_library_call(name: str) -> bool:
    """A module-level call of an HTTP library that sends a request to its URL argument."""
    if name.startswith(("requests.", "httpx.")):
        return name.rsplit(".", 1)[-1] in SSRF_LIBRARY_SENDERS
    return name.startswith(SSRF_PREFIXES)
SSRF_FUNCS = {
    "urlopen",
    # MCP SDK clients that connect to the server at ``url`` (phase 3 D7, PR-23).
    "mcp.client.sse.sse_client", "mcp.client.streamable_http.streamablehttp_client",
    "mcp.client.streamable_http.streamable_http_client", "mcp.client.websocket.websocket_client",
}
# MCP SDK: the stdio transport starts ``command`` with ``args`` as a local process. Launchers such as ``npx`` and
# ``uvx`` take the code to run from the arguments, so either one from user input runs the client's code (PR-23).
MCP_STDIO_PARAMS = frozenset({"mcp.StdioServerParameters", "mcp.client.stdio.StdioServerParameters"})
# ``requests.request(method, url)``: the URL is the second argument (phase 3 D7a).
SSRF_METHOD_FIRST = frozenset({"requests.request", "requests.api.request", "httpx.request", "httpx.stream",
                               "urllib3.request"})
# HTTP client objects (phase 3 D7a). ``requests.Session()``, ``httpx.AsyncClient()`` or
# ``aiohttp.ClientSession()`` send a request to the URL given to their request methods, like the module
# functions. Modern code makes most of its outgoing requests through one of these.
HTTP_CLIENT_FACTORIES = frozenset({
    "requests.Session", "requests.session", "requests.sessions.Session", "requests.sessions.session",
    "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "aiohttp.client.ClientSession",
    "urllib3.PoolManager", "urllib3.ProxyManager", "urllib3.poolmanager.PoolManager",
    "urllib3.poolmanager.ProxyManager", "urllib.request.build_opener",
    "tornado.httpclient.AsyncHTTPClient", "tornado.httpclient.HTTPClient",
})
HTTP_CLIENT_LIBRARIES = ("requests", "httpx", "aiohttp", "urllib3", "urllib.request", "tornado.httpclient")
# request method -> position of the URL argument (the keyword is ``url`` in every one of these libraries)
HTTP_CLIENT_METHODS = {
    **{m: 0 for m in ("get", "post", "put", "patch", "delete", "head", "options", "ws_connect", "open",
                      "fetch")},
    "request": 1, "stream": 1, "urlopen": 1,
}
WEAK_HASHES = {"md5", "sha1"}

REDIRECT_FUNCS = {
    "flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect",
    "django.http.HttpResponseRedirect", "django.http.HttpResponsePermanentRedirect",
    "starlette.responses.RedirectResponse", "fastapi.responses.RedirectResponse",
}
RESPONSE_FUNCS = {
    "flask.make_response", "flask.Response", "werkzeug.wrappers.Response",
    "django.http.HttpResponse", "starlette.responses.HTMLResponse", "fastapi.responses.HTMLResponse",
}
# Response constructors that are a sink on their own (no route decorator needed).
DIRECT_XSS_FUNCS = {"django.http.HttpResponse", "starlette.responses.HTMLResponse",
                    "fastapi.responses.HTMLResponse"}

LDAP_SEARCH_METHODS = {
    # method -> argument positions / keywords holding the base DN and the filter
    "search": ((0, 1), ("search_base", "search_filter")),               # ldap3
    "search_s": ((0, 2), ("base", "filterstr")),                       # python-ldap
    "search_st": ((0, 2), ("base", "filterstr")),
    "search_ext": ((0, 2), ("base", "filterstr")),
    "search_ext_s": ((0, 2), ("base", "filterstr")),
    "search_paged": ((0, 1), ("search_base", "search_filter")),
}

XPATH_FUNCS = {
    "lxml.etree.XPath", "lxml.etree.ETXPath", "lxml.etree.XPathEvaluator",
    "elementpath.select", "elementpath.iter_select", "elementpath.Selector",
}
XPATH_METHODS = {"xpath"}
ETREE_FIND_METHODS = {"find", "findall", "iterfind", "findtext"}

# XML parsing calls that accept a parser object.
SAX_PARSER_FACTORIES = {"xml.sax.make_parser"}
SAX_EXTERNAL_FEATURES = {
    "xml.sax.handler.feature_external_ges", "xml.sax.handler.feature_external_pes",
    "feature_external_ges", "feature_external_pes",
    "http://xml.org/sax/features/external-general-entities",
    "http://xml.org/sax/features/external-parameter-entities",
}
LXML_PARSERS = {"lxml.etree.XMLParser", "lxml.etree.XMLPullParser", "lxml.etree.XSLTAccessControl"}
XML_PARSE_METHODS = {"parse", "feed", "parseString"}

# ``random`` module functions that are predictable (CWE-330). ``SystemRandom``
# is not listed: it reads os.urandom.
WEAK_RANDOM_FUNCS = {
    "random", "randint", "randrange", "choice", "choices", "sample", "shuffle", "getrandbits",
    "randbytes", "uniform", "triangular", "normalvariate", "gauss", "betavariate",
    "expovariate", "gammavariate", "lognormvariate", "vonmisesvariate", "paretovariate",
    "weibullvariate", "binomialvariate",
}
SECURITY_WORDS = (
    "token", "secret", "password", "passwd", "session", "cookie", "nonce", "salt", "otp",
    "csrf", "auth", "remember", "apikey", "api_key", "reset", "verify", "key",
)

SESSION_OBJECTS = {"flask.session", "session"}

# Methods that store their argument inside the receiver (taint by side effect).
MUTATORS = {
    "append", "extend", "insert", "add", "update", "write", "writelines", "set", "setdefault",
    "put", "put_nowait", "appendleft", "extendleft", "push", "__setitem__", "read_string",
    "read_dict",
}
