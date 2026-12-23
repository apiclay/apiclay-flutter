/// ApiClay Flutter & Dart SDK.
///
/// Production hardening:
///   - Cross-platform `package:http` (works on iOS, Android, Web, and desktop — no top-level `dart:io` crash on Web).
///   - Persistent reusable `http.Client` (keep-alive & TLS session reuse) with per-request timeout.
///   - Instantiable `ApiClayClient` + static `ApiClay` facade.
///   - Strict `appId`, HTTPS-only `baseUrl`, anti-traversal `route`, HTTP method, header, and 256 KiB body validation.
///   - Singleflight auth coalescing, pluggable secure storage (`ApiClayPassStore`), 24h proactive `/swap`
///     with server `Date` clock-skew adjustment, and `/v1/client-apps/nonce` attestation hook.
///   - Transparent `403 AUTH_FAILED` & `403 ATTESTATION_REQUIRED` recovery, neutral 402 masking,
///     structured `{code, message}` error parsing (never leaks raw HTML/bodies), safe non-JSON 2xx & 204 handling,
///     and non-blocking per-second departure pacing.
library apiclay;

import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:http/http.dart' as http;

import 'src/platform_stub.dart' if (dart.library.io) 'src/platform_io.dart' as platform_detect;

class ApiClayException implements Exception {
  final String code;
  final String message;
  final int status;
  final int retryAfter;

  const ApiClayException(
    this.code,
    this.message,
    this.status, {
    this.retryAfter = 0,
  });

  @override
  String toString() => retryAfter > 0
      ? 'ApiClayException($code, status=$status, retryAfter=$retryAfter): $message'
      : 'ApiClayException($code, status=$status): $message';
}

enum AttestationMode { auto, required, off }

class PassRecord {
  final String pass;
  final String deviceId;
  final int expiresAt;
  final int perSecondLimit;
  final bool attested;

  const PassRecord({
    required this.pass,
    required this.deviceId,
    required this.expiresAt,
    required this.perSecondLimit,
    required this.attested,
  });

  Map<String, dynamic> toJson() => {
        'pass': pass,
        'device_id': deviceId,
        'expires_at': expiresAt,
        'per_second_limit': perSecondLimit,
        'attested': attested,
      };

  static PassRecord? fromJson(Map<String, dynamic>? json) {
    if (json == null) return null;
    final pass = json['pass'];
    final exp = json['expires_at'];
    if (pass is! String || pass.isEmpty || exp is! num || exp <= 0) {
      return null;
    }
    final limit = json['per_second_limit'];
    return PassRecord(
      pass: pass,
      deviceId: json['device_id'] is String ? json['device_id'] as String : '',
      expiresAt: exp.toInt(),
      perSecondLimit: limit is num && limit.toInt() > 0 ? limit.toInt() : 2,
      attested: json['attested'] == true,
    );
  }
}

abstract class ApiClayPassStore {
  Future<PassRecord?> load(String key);
  Future<void> save(String key, PassRecord record);
  Future<void> clear(String key);
}

class InMemoryPassStore implements ApiClayPassStore {
  final Map<String, PassRecord> _store = <String, PassRecord>{};

  @override
  Future<PassRecord?> load(String key) async => _store[key];

  @override
  Future<void> save(String key, PassRecord record) async {
    _store[key] = record;
  }

  @override
  Future<void> clear(String key) async {
    _store.remove(key);
  }
}

abstract class ApiClayAttestationProvider {
  Future<Map<String, dynamic>> attestRegistration(String nonce, String appId);

  Future<Map<String, dynamic>> attestSwap(String nonce, String appId, String deviceId) =>
      attestRegistration(nonce, appId);

  Future<void> resetKey(String appId) async {}
}

class _SwapOutcome {
  final PassRecord? record;
  final bool requireAttestation;
  const _SwapOutcome({this.record, this.requireAttestation = false});
}

class ApiClayClient {
  static const String defaultBaseUrl = 'https://api.apiclay.com';
  static const int maxBodyBytes = 256 * 1024;
  static const int _swapBeforeExpirySec = 86400;
  static const int _fallbackPassTtlSec = 7 * 86400;
  static const int _swapBackoffBaseSec = 10;
  static const int _swapBackoffMaxSec = 1800;
  static const int _swapBackoffJitterCapMs = 30000;
  static const Set<String> _deadPassErrorCodes = {
    'PASS_INVALID',
    'PASS_EXPIRED',
    'DEVICE_UNKNOWN',
    'AUTH_FAILED',
    'ATTESTATION_REQUIRED',
  };
  static const Set<String> _fatalSwapErrorCodes = {
    'APP_PAUSED',
    'BLOCKED',
    'ORIGIN_NOT_ALLOWED',
    'ACCOUNT_INACTIVE',
  };

  static final RegExp _appIdRe = RegExp(r'^app_[A-Za-z0-9_-]{1,60}$');
  static final RegExp _requestIdRe = RegExp(r'^[A-Za-z0-9._-]{1,128}$');
  static final RegExp _headerNameRe = RegExp(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$");
  static final RegExp _forbiddenPctRe = RegExp(r'%(?:2e|2f|5c|25|00|3f|23|3b)', caseSensitive: false);
  static const Set<String> _allowedMethods = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'};
  static const Set<String> _forbiddenHeaders = {
    'authorization',
    'x-apiclay-app-id',
    'host',
    'content-length',
    'connection',
    'transfer-encoding',
  };

  final DateTime Function() _clock;
  final Random _rng;
  http.Client? _httpClient;
  bool _ownsHttpClient = false;

  String _appId = '';
  String _baseUrl = defaultBaseUrl;
  String _appVersion = '';
  String _platform = '';
  Duration _timeout = const Duration(seconds: 30);
  int _maxRetries = 1;
  ApiClayPassStore _passStore = InMemoryPassStore();
  ApiClayAttestationProvider? _attestationProvider;
  AttestationMode _attestationMode = AttestationMode.auto;

  PassRecord? _memPass;
  int _perSecondLimit = 2;
  int _serverClockOffsetSec = 0;
  int _swapFailureCount = 0;
  int _swapNextRetryAtMs = 0;
  int _nextSlotAtMs = 0;
  Future<PassRecord>? _inFlightAuth;

  ApiClayClient({
    http.Client? httpClient,
    DateTime Function()? clock,
    Random? random,
  })  : _clock = clock ?? (() => DateTime.now().toUtc()),
        _rng = random ?? Random() {
    if (httpClient != null) {
      _httpClient = httpClient;
      _ownsHttpClient = false;
    }
  }

  String get platform => _platform;

  void start({
    String? ios,
    String? android,
    String? web,
    String? appId,
    String? platform,
    String baseUrl = defaultBaseUrl,
    String appVersion = '',
    Duration timeout = const Duration(seconds: 30),
    int maxRetries = 1,
    bool allowInsecureHttp = false,
    http.Client? httpClient,
    ApiClayPassStore? passStore,
    ApiClayAttestationProvider? attestationProvider,
    AttestationMode attestationMode = AttestationMode.auto,
  }) {
    final plat = (platform ?? platform_detect.currentPlatform()).trim().toLowerCase();
    final selected = appId ??
        (plat == 'ios'
            ? ios
            : plat == 'android'
                ? android
                : plat == 'web'
                    ? web
                    : null);
    if (selected == null || selected.trim().isEmpty) {
      throw ArgumentError(
        'ApiClay.start requires a valid App ID for platform "$plat" '
        '(pass `ios`, `android`, `web`, or explicit `appId`).',
      );
    }

    final cleanAppId = validateAppId(selected);
    final cleanBase = validateBaseUrl(baseUrl, allowInsecureHttp: allowInsecureHttp);
    final cleanVersion = validateAppVersion(appVersion);
    if (timeout <= Duration.zero) {
      throw ArgumentError('timeout must be positive');
    }
    if (maxRetries < 0 || maxRetries > 5) {
      throw ArgumentError('maxRetries must be between 0 and 5');
    }

    final identityChanged = _appId != cleanAppId || _baseUrl != cleanBase;
    _appId = cleanAppId;
    _baseUrl = cleanBase;
    _appVersion = cleanVersion;
    _platform = plat;
    _timeout = timeout;
    _maxRetries = maxRetries;
    _attestationProvider = attestationProvider;
    _attestationMode = attestationMode;
    if (passStore != null) {
      _passStore = passStore;
    }
    if (httpClient != null) {
      if (_ownsHttpClient) {
        _httpClient?.close();
      }
      _httpClient = httpClient;
      _ownsHttpClient = false;
    } else if (_httpClient == null) {
      _httpClient = http.Client();
      _ownsHttpClient = true;
    }
    if (identityChanged) {
      _memPass = null;
      _inFlightAuth = null;
      _perSecondLimit = 2;
      _serverClockOffsetSec = 0;
      _swapFailureCount = 0;
      _swapNextRetryAtMs = 0;
      _nextSlotAtMs = 0;
    }
  }

  void close() {
    if (_ownsHttpClient) {
      _httpClient?.close();
      _httpClient = null;
      _ownsHttpClient = false;
    }
  }

  String _storageKey() => 'apiclay_pass_v1:$_appId@$_baseUrl';

  int _nowServerSec() => (_clock().millisecondsSinceEpoch ~/ 1000) + _serverClockOffsetSec;

  http.Client _client() {
    if (_httpClient == null) {
      _httpClient = http.Client();
      _ownsHttpClient = true;
    }
    return _httpClient!;
  }

  void _updateClockOffset(Map<String, String> headers) {
    final rawDate = _headerValue(headers, 'date');
    if (rawDate == null) return;
    final parsed = parseHttpDate(rawDate);
    if (parsed == null) return;
    _serverClockOffsetSec =
        (parsed.millisecondsSinceEpoch ~/ 1000) - (_clock().millisecondsSinceEpoch ~/ 1000);
  }

  Future<PassRecord?> _loadCachedPass() async {
    if (_memPass != null) return _memPass;
    final stored = await _passStore.load(_storageKey());
    if (stored != null) {
      _memPass = stored;
      _perSecondLimit = max(1, stored.perSecondLimit);
    }
    return stored;
  }

  Future<void> _saveCachedPass(PassRecord record) async {
    _memPass = record;
    _swapFailureCount = 0;
    _swapNextRetryAtMs = 0;
    _perSecondLimit = max(1, record.perSecondLimit);
    await _passStore.save(_storageKey(), record);
  }

  Future<void> _clearCachedPass() async {
    _memPass = null;
    _swapFailureCount = 0;
    _swapNextRetryAtMs = 0;
    await _passStore.clear(_storageKey());
  }

  void _recordSwapBackoff(int retryAfterSec) {
    _swapFailureCount += 1;
    final serverWait = max(0, retryAfterSec);
    final baseSec = max(_swapBackoffBaseSec, serverWait);
    final shift = min(_swapFailureCount - 1, 10);
    final expSec = min(_swapBackoffMaxSec, baseSec * (1 << shift));
    final backoffSec = max(serverWait, expSec);
    final jitterCapMs = min(_swapBackoffJitterCapMs, backoffSec * 250);
    final jitterMs = jitterCapMs > 0 ? (_rng.nextDouble() * jitterCapMs).floor() : 0;
    final nextRetry = _clock().millisecondsSinceEpoch + backoffSec * 1000 + jitterMs;
    if (nextRetry > _swapNextRetryAtMs) {
      _swapNextRetryAtMs = nextRetry;
    }
  }

  Future<http.Response> _sendRequest({
    required String method,
    required Uri uri,
    required Map<String, String> headers,
    List<int>? bodyBytes,
    Duration? timeout,
  }) async {
    final effectiveTimeout = timeout ?? _timeout;
    final req = http.Request(method, uri);
    req.followRedirects = false;
    req.headers.addAll(headers);
    if (bodyBytes != null) {
      req.bodyBytes = bodyBytes;
    }
    try {
      final streamed = await _client().send(req).timeout(effectiveTimeout);
      final resp = await http.Response.fromStream(streamed).timeout(effectiveTimeout);
      _updateClockOffset(resp.headers);
      return resp;
    } on TimeoutException {
      throw ApiClayException(
        'REQUEST_TIMEOUT',
        'Request timed out after ${effectiveTimeout.inMilliseconds}ms',
        408,
      );
    } on ApiClayException {
      rethrow;
    } catch (e) {
      throw ApiClayException('NETWORK_ERROR', e.toString(), 0);
    }
  }

  Future<PassRecord> _ensurePass({
    bool forceRegister = false,
    bool requireAttestation = false,
    Duration? timeout,
  }) async {
    if (_appId.isEmpty) {
      throw const ApiClayException(
        'NOT_CONFIGURED',
        'Call ApiClay.start(...) before ApiClay.call(...)',
        0,
      );
    }
    if (!forceRegister && !requireAttestation) {
      final cached = await _loadCachedPass();
      if (cached != null) {
        final now = _nowServerSec();
        if (cached.expiresAt - now > _swapBeforeExpirySec ||
            (cached.expiresAt > now && _clock().millisecondsSinceEpoch < _swapNextRetryAtMs)) {
          return cached;
        }
      }
    }
    if (_inFlightAuth != null) {
      final pending = await _inFlightAuth!;
      if (!forceRegister && (!requireAttestation || pending.attested)) {
        return pending;
      }
    }

    final task = () async {
      var needAttestation = requireAttestation;
      if (!forceRegister) {
        final stored = await _loadCachedPass();
        if (stored != null) {
          final now = _nowServerSec();
          final attOk = !needAttestation || stored.attested;
          if (attOk && stored.expiresAt - now > _swapBeforeExpirySec) {
            return stored;
          }
          if (attOk && stored.expiresAt > now) {
            if (_clock().millisecondsSinceEpoch < _swapNextRetryAtMs) {
              return stored;
            }
            final outcome = await _swapPass(stored, timeout: timeout);
            if (outcome.record != null) return outcome.record!;
            if (outcome.requireAttestation) {
              needAttestation = true;
            }
          }
        }
      }
      return _registerDevice(requireAttestation: needAttestation, timeout: timeout);
    }();

    _inFlightAuth = task;
    try {
      return await task;
    } finally {
      if (identical(_inFlightAuth, task)) {
        _inFlightAuth = null;
      }
    }
  }

  Future<String> _fetchNonce({Duration? timeout}) async {
    final resp = await _sendRequest(
      method: 'POST',
      uri: Uri.parse('$_baseUrl/v1/client-apps/nonce'),
      headers: {
        'Content-Type': 'application/json',
        'X-ApiClay-App-Id': _appId,
      },
      bodyBytes: utf8.encode(jsonEncode({'app_id': _appId})),
      timeout: timeout,
    );
    final json = _parseJsonObjectOrNull(resp.body);
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw _buildApiError(resp, json, defaultCode: 'AUTH_FAILED', defaultMessage: 'Failed to issue nonce');
    }
    final nonce = json?['nonce'];
    if (nonce is! String || nonce.isEmpty) {
      throw const ApiClayException('AUTH_FAILED', 'Server returned an invalid nonce', 502);
    }
    return nonce;
  }

  Future<PassRecord> _registerDevice({
    bool requireAttestation = false,
    Duration? timeout,
  }) async {
    final provider = _attestationProvider;
    final wantAttest = _attestationMode == AttestationMode.required ||
        requireAttestation ||
        (_attestationMode == AttestationMode.auto && provider != null);

    if (wantAttest && provider == null) {
      throw const ApiClayException(
        'ATTESTATION_REQUIRED',
        'Phone check is enabled; configure attestationProvider in ApiClay.start(...)',
        403,
      );
    }

    Future<PassRecord> attempt(bool useAttest) async {
      final payload = <String, dynamic>{'app_id': _appId};
      if (useAttest) {
        final nonce = await _fetchNonce(timeout: timeout);
        final att = await provider!.attestRegistration(nonce, _appId);
        payload['nonce'] = nonce;
        payload['attestation'] = att;
      }
      final resp = await _sendRequest(
        method: 'POST',
        uri: Uri.parse('$_baseUrl/v1/client-apps/device'),
        headers: {
          'Content-Type': 'application/json',
          'X-ApiClay-App-Id': _appId,
        },
        bodyBytes: utf8.encode(jsonEncode(payload)),
        timeout: timeout,
      );
      final json = _parseJsonObjectOrNull(resp.body);
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw _buildApiError(resp, json, defaultCode: 'AUTH_FAILED', defaultMessage: 'Failed to register device');
      }
      final pass = json?['pass'];
      if (pass is! String || pass.isEmpty) {
        throw const ApiClayException('AUTH_FAILED', 'Server returned an invalid device pass', 502);
      }
      final rawExp = json?['expires_at'];
      final expiresAt = rawExp is num && rawExp.toInt() > 0
          ? rawExp.toInt()
          : _nowServerSec() + _fallbackPassTtlSec;
      final rawLim = json?['per_second_limit'];
      final limit = rawLim is num && rawLim.toInt() > 0 ? rawLim.toInt() : 2;
      final record = PassRecord(
        pass: pass,
        deviceId: json?['device_id'] is String ? json!['device_id'] as String : '',
        expiresAt: expiresAt,
        perSecondLimit: limit,
        attested: useAttest,
      );
      await _saveCachedPass(record);
      return record;
    }

    try {
      return await attempt(wantAttest);
    } on ApiClayException catch (e) {
      if (e.status == 403 &&
          (e.code == 'ATTESTATION_REQUIRED' || e.code == 'ATTESTATION_FAILED') &&
          provider != null) {
        if (!wantAttest && _attestationMode != AttestationMode.off) {
          return attempt(true);
        }
        if (wantAttest) {
          await provider.resetKey(_appId);
          return attempt(true);
        }
      }
      rethrow;
    }
  }

  Future<_SwapOutcome> _swapPass(PassRecord current, {Duration? timeout}) async {
    final provider = _attestationProvider;
    final payload = <String, dynamic>{};
    final useAttest = current.attested && provider != null;
    http.Response resp;
    try {
      if (useAttest) {
        final nonce = await _fetchNonce(timeout: timeout);
        final att = await provider.attestSwap(nonce, _appId, current.deviceId);
        payload['nonce'] = nonce;
        payload['attestation'] = att;
      }
      resp = await _sendRequest(
        method: 'POST',
        uri: Uri.parse('$_baseUrl/v1/client-apps/swap'),
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ${current.pass}',
          'X-ApiClay-App-Id': _appId,
        },
        bodyBytes: utf8.encode(jsonEncode(payload)),
        timeout: timeout,
      );
    } on ApiClayException catch (e) {
      if (_isFatalSwapError(e.status, e.code)) {
        rethrow;
      }
      _recordSwapBackoff(e.retryAfter);
      return _SwapOutcome(record: current);
    } catch (_) {
      _recordSwapBackoff(0);
      return _SwapOutcome(record: current);
    }
    final json = _parseJsonObjectOrNull(resp.body);
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      final rawCode = json?['code'];
      final code = rawCode is String ? rawCode : '';
      if (_isFatalSwapError(resp.statusCode, code)) {
        throw _buildApiError(resp, json, defaultCode: code, defaultMessage: 'Client App access denied');
      }
      if (_isDeadPassResponse(resp.statusCode, code)) {
        await _clearCachedPass();
        return _SwapOutcome(record: null, requireAttestation: code == 'ATTESTATION_REQUIRED');
      }
      final retryAfter = max(
        parseRetryAfter(_headerValue(resp.headers, 'retry-after'), now: _clock()),
        _parseBodyRetryAfter(json),
      );
      _recordSwapBackoff(retryAfter);
      return _SwapOutcome(record: current);
    }
    final pass = json?['pass'];
    if (pass is! String || pass.isEmpty) {
      _recordSwapBackoff(_parseBodyRetryAfter(json));
      return _SwapOutcome(record: current);
    }
    final rawExp = json?['expires_at'];
    final expiresAt = rawExp is num && rawExp.toInt() > 0
        ? rawExp.toInt()
        : _nowServerSec() + _fallbackPassTtlSec;
    final rawLim = json?['per_second_limit'];
    final limit = rawLim is num && rawLim.toInt() > 0 ? rawLim.toInt() : _perSecondLimit;
    final rawDev = json?['device_id'];
    final record = PassRecord(
      pass: pass,
      deviceId: rawDev is String && rawDev.isNotEmpty ? rawDev : current.deviceId,
      expiresAt: expiresAt,
      perSecondLimit: limit,
      attested: useAttest || current.attested,
    );
    await _saveCachedPass(record);
    return _SwapOutcome(record: record);
  }

  Future<void> _acquireSlot({int cost = 1}) async {
    final units = max(1, cost);
    final intervalMs = (1000.0 * units / max(1, _perSecondLimit)).ceil();
    final nowMs = _clock().millisecondsSinceEpoch;
    final waitMs = max(0, _nextSlotAtMs - nowMs);
    _nextSlotAtMs = max(nowMs, _nextSlotAtMs) + intervalMs;
    if (waitMs > 0) {
      await Future<void>.delayed(Duration(milliseconds: waitMs));
    }
  }

  Future<dynamic> call(
    String route, [
    Map<String, dynamic> params = const {},
    String method = 'GET',
    Map<String, String> headers = const {},
    Object? body,
    String? requestId,
    Duration? timeout,
    int? maxRetriesOverride,
  ]) async {
    final cleanRoute = validateRoute(route);
    final cleanMethod = validateMethod(method);
    final cleanHeaders = validateCustomHeaders(headers);
    if (requestId != null && requestId.trim().isNotEmpty) {
      final reqId = requestId.trim();
      if (!_requestIdRe.hasMatch(reqId)) {
        throw ArgumentError('Invalid X-Request-ID format');
      }
      cleanHeaders['X-Request-ID'] = reqId;
    }

    var uri = Uri.parse('$_baseUrl/v1/api/$cleanRoute');
    List<int>? bodyBytes;
    if (cleanMethod == 'GET' || cleanMethod == 'HEAD') {
      final qp = <String, dynamic>{};
      params.forEach((k, v) {
        if (v == null) return;
        if (v is List) {
          final items = v
              .where((item) => item != null)
              .map((item) => item is Map || item is List ? jsonEncode(item) : item.toString())
              .toList();
          if (items.isNotEmpty) qp[k] = items;
        } else if (v is Map) {
          qp[k] = jsonEncode(v);
        } else {
          qp[k] = v.toString();
        }
      });
      if (qp.isNotEmpty) {
        uri = uri.replace(queryParameters: qp);
      }
    } else {
      final hasExplicitBody = body != null;
      final hasParams = params.isNotEmpty;
      if (cleanMethod != 'DELETE' || hasExplicitBody || hasParams) {
        final rawPayload = hasExplicitBody ? body : params;
        final encoded = rawPayload is List<int>
            ? rawPayload
            : utf8.encode(rawPayload is String ? rawPayload : jsonEncode(rawPayload));
        if (encoded.length > maxBodyBytes) {
          throw const ApiClayException('BODY_TOO_LARGE', 'Request body exceeds $maxBodyBytes byte limit', 413);
        }
        if (!cleanHeaders.keys.any((k) => k.toLowerCase() == 'content-type')) {
          cleanHeaders['Content-Type'] = 'application/json';
        }
        bodyBytes = encoded;
      }
    }

    final isIdempotent = cleanMethod == 'GET' || cleanMethod == 'HEAD';
    final allowedRetries = maxRetriesOverride != null
        ? maxRetriesOverride.clamp(0, 5)
        : (isIdempotent ? _maxRetries : 0);

    var attempt = 0;
    while (true) {
      var passRecord = await _ensurePass(timeout: timeout);
      await _acquireSlot(cost: 1);

      Future<http.Response> exec(String tok) {
        final reqHeaders = <String, String>{
          ...cleanHeaders,
          'Authorization': 'Bearer $tok',
        };
        if (_appVersion.isNotEmpty) {
          reqHeaders['X-ApiClay-App-Version'] = _appVersion;
        }
        return _sendRequest(
          method: cleanMethod,
          uri: uri,
          headers: reqHeaders,
          bodyBytes: bodyBytes,
          timeout: timeout,
        );
      }

      http.Response resp;
      try {
        resp = await exec(passRecord.pass);
      } on ApiClayException catch (e) {
        if (attempt < allowedRetries && (e.code == 'NETWORK_ERROR' || e.code == 'REQUEST_TIMEOUT')) {
          attempt++;
          await Future<void>.delayed(Duration(milliseconds: 100 * attempt + _rng.nextInt(150)));
          continue;
        }
        rethrow;
      }

      if (resp.statusCode >= 200 && resp.statusCode < 300) {
        return _decodeSuccessBody(resp, cleanMethod);
      }

      var errJson = _parseJsonObjectOrNull(resp.body);
      final rawErrCode = errJson?['code'];
      final errCode = rawErrCode is String ? rawErrCode : '';
      if (_isDeadPassResponse(resp.statusCode, errCode)) {
        await _clearCachedPass();
        passRecord = await _ensurePass(
          forceRegister: true,
          requireAttestation: errCode == 'ATTESTATION_REQUIRED',
          timeout: timeout,
        );
        resp = await exec(passRecord.pass);
        if (resp.statusCode >= 200 && resp.statusCode < 300) {
          return _decodeSuccessBody(resp, cleanMethod);
        }
        errJson = _parseJsonObjectOrNull(resp.body);
      }

      final retryAfter = parseRetryAfter(_headerValue(resp.headers, 'retry-after'), now: _clock());
      if (attempt < allowedRetries && resp.statusCode == 503) {
        attempt++;
        final waitMs = (retryAfter >= 1 && retryAfter <= 5)
            ? retryAfter * 1000
            : (150 * attempt + _rng.nextInt(150));
        await Future<void>.delayed(Duration(milliseconds: waitMs));
        continue;
      }

      throw _buildApiError(resp, errJson, defaultCode: 'API_ERROR', defaultMessage: 'HTTP ${resp.statusCode}');
    }
  }

  dynamic _decodeSuccessBody(http.Response resp, String method) {
    if (method == 'HEAD' || resp.statusCode == 204 || resp.statusCode == 205) {
      return null;
    }
    final ct = (_headerValue(resp.headers, 'content-type') ?? '').toLowerCase();
    if (ct.contains('json')) {
      if (resp.body.isEmpty) return null;
      try {
        return jsonDecode(resp.body);
      } catch (_) {
        throw ApiClayException('INVALID_RESPONSE', 'Server returned malformed JSON', resp.statusCode);
      }
    }
    if (ct.startsWith('text/') || ct.contains('xml') || ct.contains('csv') || ct.contains('markdown')) {
      return resp.body;
    }
    if (ct.isEmpty) {
      if (resp.body.isEmpty) return null;
      try {
        return jsonDecode(resp.body);
      } catch (_) {
        return resp.body;
      }
    }
    return resp.bodyBytes;
  }

  static bool _isDeadPassResponse(int status, String code) =>
      (status == 401 || status == 403) && _deadPassErrorCodes.contains(code);

  static bool _isFatalSwapError(int status, String code) =>
      status == 403 && _fatalSwapErrorCodes.contains(code);

  static int _parseBodyRetryAfter(Map<String, dynamic>? json) {
    final raw = json?['retry_after'];
    if (raw is num && raw.isFinite && raw > 0) {
      return raw.ceil();
    }
    return 0;
  }

  ApiClayException _buildApiError(
    http.Response resp,
    Map<String, dynamic>? json, {
    required String defaultCode,
    required String defaultMessage,
  }) {
    final retryAfter = max(
      parseRetryAfter(_headerValue(resp.headers, 'retry-after'), now: _clock()),
      _parseBodyRetryAfter(json),
    );
    final rawCode = json?['code'];
    final rawMsg = json?['message'];
    final code = rawCode is String && rawCode.isNotEmpty ? rawCode : null;
    final msg = rawMsg is String && rawMsg.isNotEmpty ? rawMsg : null;

    if (resp.statusCode == 402 || code == 'INSUFFICIENT_BALANCE') {
      return const ApiClayException('INSUFFICIENT_BALANCE', 'Service temporarily unavailable', 402);
    }
    if (resp.statusCode == 429) {
      return ApiClayException('RATE_LIMIT_REACHED', msg ?? 'RATE LIMIT reached', 429, retryAfter: retryAfter);
    }
    return ApiClayException(code ?? defaultCode, msg ?? defaultMessage, resp.statusCode, retryAfter: retryAfter);
  }

  static String? _headerValue(Map<String, String> headers, String lowerName) {
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == lowerName) return entry.value;
    }
    return null;
  }

  static Map<String, dynamic>? _parseJsonObjectOrNull(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith('{')) return null;
    try {
      final decoded = jsonDecode(trimmed);
      return decoded is Map<String, dynamic> ? decoded : null;
    } catch (_) {
      return null;
    }
  }

  static String validateAppId(String raw) {
    final trimmed = raw.trim();
    if (!_appIdRe.hasMatch(trimmed)) {
      throw ArgumentError('ApiClay.start requires a valid public appId matching ^app_[A-Za-z0-9_-]{1,60}\$');
    }
    return trimmed;
  }

  static String validateBaseUrl(String raw, {bool allowInsecureHttp = false}) {
    final trimmed = raw.trim();
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      throw ArgumentError('Invalid ApiClay baseUrl: "$trimmed"');
    }
    final scheme = uri.scheme.toLowerCase();
    if (scheme != 'https' && !(allowInsecureHttp && scheme == 'http')) {
      throw ArgumentError(
        'ApiClay baseUrl must use https:// (got "$scheme"). Pass allowInsecureHttp: true only for local development.',
      );
    }
    if (uri.userInfo.isNotEmpty) {
      throw ArgumentError('ApiClay baseUrl must not include embedded credentials');
    }
    if (uri.hasQuery || uri.hasFragment) {
      throw ArgumentError('ApiClay baseUrl must not include query parameters or fragments');
    }
    return trimmed.replaceAll(RegExp(r'/+$'), '');
  }

  static String validateAppVersion(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return '';
    for (final cu in trimmed.codeUnits) {
      if (!((cu >= 0x20 && cu <= 0x7E) || (cu >= 0xA0 && cu <= 0xFF))) {
        throw ArgumentError('ApiClay appVersion contains invalid header characters');
      }
    }
    return trimmed.length > 64 ? trimmed.substring(0, 64) : trimmed;
  }

  static String validateRoute(String raw) {
    final trimmed = raw.trim().replaceAll(RegExp(r'^/+|/+$'), '');
    if (trimmed.isEmpty) {
      throw ArgumentError('ApiClay.call requires a non-empty route');
    }
    for (final cu in trimmed.codeUnits) {
      if (cu <= 0x20 || cu == 0x7F) {
        throw ArgumentError('ApiClay route must not contain whitespace or control characters');
      }
    }
    if (trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('\\') || trimmed.contains('//')) {
      throw ArgumentError('ApiClay route must not contain "?", "#", "\\", or "//"');
    }
    if (_forbiddenPctRe.hasMatch(trimmed)) {
      throw ArgumentError('ApiClay route contains disallowed percent-encoded traversal sequences');
    }
    for (final seg in trimmed.split('/')) {
      if (seg.isEmpty || seg == '.' || seg == '..') {
        throw ArgumentError('ApiClay route must not contain "." or ".." segments');
      }
    }
    return trimmed;
  }

  static String validateMethod(String raw) {
    final m = raw.trim().toUpperCase();
    if (!_allowedMethods.contains(m)) {
      throw ArgumentError('Unsupported HTTP method "$m"');
    }
    return m;
  }

  static Map<String, String> validateCustomHeaders(Map<String, String> raw) {
    final out = <String, String>{};
    raw.forEach((k, v) {
      final name = k.trim();
      if (!_headerNameRe.hasMatch(name)) {
        throw ArgumentError('Invalid HTTP header name "$name"');
      }
      if (_forbiddenHeaders.contains(name.toLowerCase())) {
        throw ArgumentError('Header "$name" cannot be overridden');
      }
      for (final cu in v.codeUnits) {
        if (!((cu >= 0x20 && cu <= 0x7E) || (cu >= 0xA0 && cu <= 0xFF))) {
          throw ArgumentError('Invalid characters in HTTP header "$name"');
        }
      }
      out[name] = v;
    });
    return out;
  }

  static int parseRetryAfter(String? raw, {DateTime? now}) {
    final s = raw?.trim();
    if (s == null || s.isEmpty) return 0;
    final numVal = double.tryParse(s);
    if (numVal != null) {
      return numVal.isFinite && numVal > 0 ? numVal.ceil() : 0;
    }
    final dt = parseHttpDate(s);
    if (dt == null) return 0;
    final ref = now ?? DateTime.now().toUtc();
    final delta = (dt.difference(ref).inMilliseconds / 1000.0).ceil();
    return delta > 0 ? delta : 0;
  }

  static DateTime? parseHttpDate(String raw) {
    // Pure-Dart RFC 9110 IMF-fixdate parser (no `dart:io` dependency so Flutter Web works).
    // Example: "Fri, 04 Dec 2026 16:45:00 GMT"
    const months = {
      'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6,
      'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10, 'nov': 11, 'dec': 12,
    };
    final m = RegExp(
      r'^[A-Za-z]{3},\s+(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+GMT$',
    ).firstMatch(raw.trim());
    if (m == null) return null;
    final month = months[m.group(2)!.toLowerCase()];
    if (month == null) return null;
    return DateTime.utc(
      int.parse(m.group(3)!),
      month,
      int.parse(m.group(1)!),
      int.parse(m.group(4)!),
      int.parse(m.group(5)!),
      int.parse(m.group(6)!),
    );
  }
}

/// Default singleton facade matching dashboard snippets (`ApiClay.start(...)`, `ApiClay.call(...)`).
class ApiClay {
  static final ApiClayClient _default = ApiClayClient();

  static void start({
    String? ios,
    String? android,
    String? web,
    String? appId,
    String? platform,
    String baseUrl = ApiClayClient.defaultBaseUrl,
    String appVersion = '',
    Duration timeout = const Duration(seconds: 30),
    int maxRetries = 1,
    bool allowInsecureHttp = false,
    http.Client? httpClient,
    ApiClayPassStore? passStore,
    ApiClayAttestationProvider? attestationProvider,
    AttestationMode attestationMode = AttestationMode.auto,
  }) {
    _default.start(
      ios: ios,
      android: android,
      web: web,
      appId: appId,
      platform: platform,
      baseUrl: baseUrl,
      appVersion: appVersion,
      timeout: timeout,
      maxRetries: maxRetries,
      allowInsecureHttp: allowInsecureHttp,
      httpClient: httpClient,
      passStore: passStore,
      attestationProvider: attestationProvider,
      attestationMode: attestationMode,
    );
  }

  static void stop() => _default.close();

  static Future<dynamic> call(
    String route, [
    Map<String, dynamic> params = const {},
    String method = 'GET',
    Map<String, String> headers = const {},
    Object? body,
    String? requestId,
    Duration? timeout,
    int? maxRetriesOverride,
  ]) =>
      _default.call(
        route,
        params,
        method,
        headers,
        body,
        requestId,
        timeout,
        maxRetriesOverride,
      );
}
