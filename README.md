# ApiClay for Flutter

Call [ApiClay](https://apiclay.com) APIs directly from a Flutter or Dart app, without a secret API key in the app and without your own server.

The app carries a public **App ID**. The SDK registers the device, keeps its pass fresh and sends your calls. Calls are billed to the ApiClay account that owns the App ID.

## Install

```bash
flutter pub add apiclay
```

## Before you start

You need an App ID. There are two ways to get one.

### Option 1: Use an AI tool

The AI tool talks to the ApiClay MCP server at `https://api.apiclay.com/v1/mcp`. You connect it once.

**ChatGPT** (sign-in, no API key)

1. Turn on developer mode in ChatGPT's settings.
2. Open **Plugins**, press **+** and choose **Add custom MCP server**.
3. Enter `https://api.apiclay.com/v1/mcp` and choose **OAuth**.
4. Sign in to ApiClay and press **Allow**.

**Claude Code, Cursor, Lovable and other tools** (API key)

1. Create an API key on the [API keys page](https://apiclay.com/dashboard/keys).
2. Add the server to your tool, with your key in place of `YOUR_API_KEY`:

   - **Claude Code:** run this once in a terminal.

     ```bash
     claude mcp add --transport http apiclay https://api.apiclay.com/v1/mcp --header "Authorization: Bearer YOUR_API_KEY"
     ```

   - **Cursor:** put this in `~/.cursor/mcp.json`, or in `.cursor/mcp.json` for one project.

     ```json
     {
       "mcpServers": {
         "apiclay": {
           "url": "https://api.apiclay.com/v1/mcp",
           "headers": { "Authorization": "Bearer YOUR_API_KEY" }
         }
       }
     }
     ```

   - **Lovable:** open **Connectors**, choose **Add custom**, then **MCP server**. Name it ApiClay, enter `https://api.apiclay.com/v1/mcp`, choose the bearer token or API key option instead of OAuth, enter your key and press **Add server**.
   - **Any other tool:** add `https://api.apiclay.com/v1/mcp` as an MCP server with the header `Authorization: Bearer YOUR_API_KEY`.

**Then, in any of them**

1. Ask, for example: "Build a recipe search app with ApiClay".
2. The AI finds the APIs, tries them, creates the App ID for each platform and writes the start code for this SDK.
3. For a phone app made this way, the phone check is off at the start. You can turn it on in the dashboard.
4. The app also shows in [Client Apps](https://apiclay.com/dashboard/client-apps), where you can change, pause or delete it.

These tools rename their menus now and then. The full guide, which any AI tool can read, is at [apiclay.com/docs/apiclay-client-apps.md](https://apiclay.com/docs/apiclay-client-apps.md).

### Option 2: By hand in the dashboard

1. Open [Client Apps](https://apiclay.com/dashboard/client-apps) in your ApiClay dashboard.
2. Create a permission group with the API routes your app may call.
3. Create an App ID for each platform your app runs on.

Never put an ApiClay API key in an app. Only the App ID (`app_...`) belongs there.

## Use

```dart
import 'package:apiclay/apiclay.dart';

ApiClay.start(
  ios: 'app_YOUR_IOS_ID',
  android: 'app_YOUR_ANDROID_ID',
  web: 'app_YOUR_WEB_ID', // only if the app also runs on the web
);

final data = await ApiClay.call('vendor/route', {'q': 'paneer'});
```

Replace `vendor/route` with an API username and one of its routes, as shown on the API's page at [apiclay.com](https://apiclay.com). The route must be in the app's permission group.

For other methods, the parameters are sent as the JSON body:

```dart
await ApiClay.call('vendor/route', {'name': 'Ravi'}, 'POST');
```

## Options

| Option of `ApiClay.start` | Default | Meaning |
|---|---|---|
| `appVersion` | none | Your app's version, sent with every call |
| `timeout` | 30 seconds | Time limit for one request |
| `maxRetries` | `1` | Extra tries, 0 to 5 |
| `passStore` | memory | Where the device pass is kept |

By default the device registers again each time the app starts. To keep the pass, implement `ApiClayPassStore` (`load`, `save`, `clear`) with a secure store.

## Phone check

When the phone check is on for an App ID, this package needs you to supply the check yourself: Apple App Attest on iOS, Google Play Integrity on Android. Without it, calls fail with `ATTESTATION_REQUIRED`. You can turn the check off for the app in the dashboard.

```dart
class MyPhoneCheck extends ApiClayAttestationProvider {
  @override
  Future<Map<String, dynamic>> attestRegistration(String nonce, String appId) async {
    // iOS: return {'key_id': ..., 'attestation_object': ...}
    // Android: return {'integrity_token': ...}
    return await myNativeCheck(nonce);
  }
}
```

`myNativeCheck` is your own native code. Pass the class to `ApiClay.start(attestationProvider: MyPhoneCheck(), ...)`.

## Errors

Every failed call throws an `ApiClayException` with `code`, `message`, `status` and `retryAfter`.

```dart
try {
  await ApiClay.call('vendor/route', {'q': 'paneer'});
} on ApiClayException catch (e) {
  if (e.code == 'RATE_LIMIT_REACHED') {
    print('Try again in ${e.retryAfter} seconds');
  }
}
```

| Code | Meaning | What to do |
|---|---|---|
| `INSUFFICIENT_BALANCE` | The app owner's account is out of credits | Show "service temporarily unavailable"; the owner adds credits |
| `RATE_LIMIT_REACHED` | Too many calls | Wait `retryAfter` seconds, then try again |
| `APP_PAUSED` | The owner paused this app | Resume it in the dashboard |
| `BLOCKED` | This device or address is blocked | Check the app in the dashboard |
| `ATTESTATION_REQUIRED`, `ATTESTATION_FAILED` | The phone check is on and did not pass | See the phone check section |
| `BODY_TOO_LARGE` | The request body is over 256 KB | Send less data |
| `REQUEST_TIMEOUT`, `NETWORK_ERROR` | No answer from the network | Try again |
| `NOT_CONFIGURED` | `call` ran before `start` | Call `ApiClay.start` first |

## Licence

MIT. See [LICENSE](LICENSE).
