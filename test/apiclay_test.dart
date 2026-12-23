import 'dart:convert';
import 'dart:math';

import 'package:apiclay/apiclay.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

class _FakeAttest extends ApiClayAttestationProvider {
  int regCalls = 0;
  int swapCalls = 0;

  @override
  Future<Map<String, dynamic>> attestRegistration(String nonce, String appId) async {
    regCalls++;
    return {'integrity_token': 'tok_$nonce'};
  }

  @override
  Future<Map<String, dynamic>> attestSwap(String nonce, String appId, String deviceId) async {
    swapCalls++;
    return {'integrity_token': 'swap_$nonce'};
  }
}

void main() {
  test('validation rejects invalid appId, non-HTTPS baseUrl, and traversal routes', () {
    expect(() => ApiClayClient.validateAppId('bad_1'), throwsArgumentError);
    expect(() => ApiClayClient.validateBaseUrl('http://api.apiclay.com'), throwsArgumentError);
    expect(() => ApiClayClient.validateBaseUrl('https://u:p@api.apiclay.com'), throwsArgumentError);
    expect(() => ApiClayClient.validateRoute('../v1/client-apps/swap'), throwsArgumentError);
    expect(() => ApiClayClient.validateRoute('vendor/%2e%2e/x'), throwsArgumentError);
    expect(() => ApiClayClient.validateRoute('vendor/a?b=1'), throwsArgumentError);
    expect(ApiClayClient.validateRoute('/vendor/items/'), 'vendor/items');
    expect(ApiClayClient.parseRetryAfter('12'), 12);
    expect(ApiClayClient.parseRetryAfter('invalid'), 0);
  });

  test('singleflight registration, persistent client, non-JSON 2xx, and 403 recovery', () async {
    final now = DateTime.utc(2026, 12, 4, 12, 0, 0);
    final nowSec = now.millisecondsSinceEpoch ~/ 1000;
    var regCalls = 0;
    final attest = _FakeAttest();

    final mockHttp = MockClient((req) async {
      final path = req.url.path;
      if (path == '/v1/client-apps/nonce') {
        return http.Response(jsonEncode({'nonce': 'n_fl_1', 'expires_in': 300}), 200,
            headers: {'content-type': 'application/json'});
      }
      if (path == '/v1/client-apps/device') {
        regCalls++;
        final body = jsonDecode(req.body) as Map<String, dynamic>;
        expect(body['app_id'], 'app_fl_ios');
        return http.Response(
          jsonEncode({
            'pass': 'fl_pass_$regCalls',
            'device_id': 'dev_fl',
            'expires_at': nowSec + 7 * 86400,
            'per_second_limit': 50,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      }
      if (path.endsWith('/md')) {
        expect(req.url.hasQuery, isFalse, reason: 'empty params must not append trailing ?');
        return http.Response('# Markdown OK', 200, headers: {'content-type': 'text/markdown'});
      }
      if (path.endsWith('/html502')) {
        return http.Response('<html>Bad Gateway</html>', 502, headers: {'content-type': 'text/html'});
      }
      if (req.headers['Authorization'] == 'Bearer fl_pass_1' && path.endsWith('/rotate')) {
        return http.Response(jsonEncode({'code': 'AUTH_FAILED', 'message': 'rotated'}), 403,
            headers: {'content-type': 'application/json'});
      }
      return http.Response(jsonEncode({'auth': req.headers['Authorization']}), 200,
          headers: {'content-type': 'application/json'});
    });

    final client = ApiClayClient(httpClient: mockHttp, clock: () => now);
    client.start(
      ios: 'app_fl_ios',
      android: 'app_fl_and',
      platform: 'ios',
      appVersion: '3.0.0',
      attestationProvider: attest,
    );

    final results = await Future.wait([
      client.call('vendor/a', {'q': 'x', 'skip': null}),
      client.call('vendor/b'),
      client.call('vendor/c'),
    ]);
    expect(results.length, 3);
    expect(regCalls, 1);
    expect(attest.regCalls, 1);

    // Non-JSON 2xx returned cleanly without FormatException
    expect(await client.call('vendor/md'), '# Markdown OK');

    // 502 HTML does not leak raw body or throw FormatException
    await expectLater(
      () => client.call('vendor/html502'),
      throwsA(isA<ApiClayException>()
          .having((e) => e.status, 'status', 502)
          .having((e) => e.message, 'message', 'HTTP 502')),
    );

    // 403 AUTH_FAILED re-registers once and succeeds
    final rotated = await client.call('vendor/rotate');
    expect(rotated['auth'], 'Bearer fl_pass_2');
    expect(regCalls, 2);
    client.close();
  });

  test('swap 429/503/network blips keep valid pass with growing backoff and only re-register on dead-pass or real expiry', () async {
    var now = DateTime.utc(2026, 12, 4, 12, 0, 0);
    var regCalls = 0;
    var swapCalls = 0;
    var swapMode = '429';

    final mockHttp = MockClient((req) async {
      final nowSec = now.millisecondsSinceEpoch ~/ 1000;
      final path = req.url.path;
      if (path == '/v1/client-apps/device') {
        regCalls++;
        return http.Response(
          jsonEncode({
            'pass': 'fl_keep_$regCalls',
            'device_id': 'dev_fl_$regCalls',
            'expires_at': nowSec + 12 * 3600,
            'per_second_limit': 50,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      }
      if (path == '/v1/client-apps/swap') {
        swapCalls++;
        switch (swapMode) {
          case '429':
            return http.Response(
              jsonEncode({'code': 'TRY_LATER', 'action': 'keep_pass', 'keep_pass': true, 'retry_after': 60}),
              429,
              headers: {'content-type': 'application/json', 'retry-after': '60'},
            );
          case '503':
            return http.Response(
              jsonEncode({'code': 'TRY_LATER', 'action': 'keep_pass', 'keep_pass': true, 'retry_after': 10}),
              503,
              headers: {'content-type': 'application/json', 'retry-after': '10'},
            );
          case 'network':
            throw Exception('socket reset');
          case 'paused':
            return http.Response(
              jsonEncode({'code': 'APP_PAUSED', 'message': 'Paused'}),
              403,
              headers: {'content-type': 'application/json'},
            );
          case 'dead':
            return http.Response(
              jsonEncode({'code': 'PASS_INVALID', 'message': 'Invalid or expired pass'}),
              403,
              headers: {'content-type': 'application/json'},
            );
          default:
            return http.Response(
              jsonEncode({
                'pass': 'fl_swapped_ok',
                'device_id': 'dev_fl_1',
                'expires_at': nowSec + 12 * 3600,
                'per_second_limit': 50,
              }),
              200,
              headers: {'content-type': 'application/json'},
            );
        }
      }
      return http.Response(
        jsonEncode({'auth': req.headers['Authorization']}),
        200,
        headers: {'content-type': 'application/json'},
      );
    });

    final client = ApiClayClient(httpClient: mockHttp, clock: () => now, random: _ZeroRandom());
    client.start(ios: 'app_fl_swap_keep', platform: 'ios', attestationMode: AttestationMode.off);

    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(regCalls, 1);

    // 1. 429 TRY_LATER + Retry-After: 60 -> keeps pass, zero re-registrations.
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 1);
    expect(regCalls, 1);

    // Inside 60s cooldown -> does not hit /swap.
    now = now.add(const Duration(seconds: 59));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 1);

    // At 60s -> hits 429 again -> backoff grows to 120s.
    now = now.add(const Duration(seconds: 1));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 2);
    expect(regCalls, 1);

    now = now.add(const Duration(seconds: 119));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 2);

    // At +120s -> 503 TRY_LATER -> keeps pass (failure #3 -> 40s backoff).
    swapMode = '503';
    now = now.add(const Duration(seconds: 1));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 3);
    expect(regCalls, 1);

    // At +40s -> network error -> keeps pass (failure #4 -> 80s backoff).
    swapMode = 'network';
    now = now.add(const Duration(seconds: 40));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_1');
    expect(swapCalls, 4);
    expect(regCalls, 1);

    // At +80s -> swap recovers -> 200 OK with same device.
    swapMode = 'ok';
    now = now.add(const Duration(seconds: 80));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_swapped_ok');
    expect(swapCalls, 5);
    expect(regCalls, 1);

    // 2. Fatal 403 APP_PAUSED throws without clearing pass or re-registering.
    swapMode = 'paused';
    await expectLater(
      () => client.call('vendor/items'),
      throwsA(isA<ApiClayException>()
          .having((e) => e.code, 'code', 'APP_PAUSED')
          .having((e) => e.status, 'status', 403)),
    );
    expect(regCalls, 1);

    // 3. Explicit 403 PASS_INVALID clears pass and re-registers.
    swapMode = 'dead';
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_2');
    expect(regCalls, 2);

    // 4. Real expiry past 12h re-registers cleanly even when /swap returns 503.
    swapMode = '503';
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_2');
    expect(regCalls, 2);
    now = now.add(const Duration(hours: 13));
    expect((await client.call('vendor/items'))['auth'], 'Bearer fl_keep_3');
    expect(regCalls, 3);
    client.close();
  });
}

class _ZeroRandom implements Random {
  @override
  bool nextBool() => false;
  @override
  double nextDouble() => 0.0;
  @override
  int nextInt(int max) => 0;
}
