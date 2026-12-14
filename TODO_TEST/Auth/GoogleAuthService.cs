using System;
using System.Collections.Generic;
using System.Configuration;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TODO_TEST.Auth
{
    /// <summary>
    /// 데스크톱 앱용 Google OAuth 2.0 로그인 (시스템 브라우저 + 루프백 리디렉션 + PKCE).
    /// https://developers.google.com/identity/protocols/oauth2/native-app
    /// </summary>
    public sealed class GoogleAuthService
    {
        private const string AuthorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth";
        private const string TokenEndpoint = "https://oauth2.googleapis.com/token";
        private const string UserInfoEndpoint = "https://openidconnect.googleapis.com/v1/userinfo";
        private const string RevokeEndpoint = "https://oauth2.googleapis.com/revoke";
        private const string Scopes = "openid email profile";

        private static readonly HttpClient Http = new HttpClient();

        private readonly string _clientId;
        private readonly string _clientSecret;

        public GoogleAuthService(string clientId, string clientSecret)
        {
            _clientId = clientId;
            _clientSecret = clientSecret;
        }

        /// <summary>
        /// App.config의 GoogleClientId / GoogleClientSecret 값으로 서비스를 만듭니다.
        /// </summary>
        /// <exception cref="InvalidOperationException">설정 값이 비어 있거나 기본값 그대로인 경우</exception>
        public static GoogleAuthService FromConfig()
        {
            string clientId = ConfigurationManager.AppSettings["GoogleClientId"];
            string clientSecret = ConfigurationManager.AppSettings["GoogleClientSecret"];

            if (IsMissing(clientId) || IsMissing(clientSecret))
            {
                throw new InvalidOperationException(
                    "App.config에 GoogleClientId와 GoogleClientSecret을 설정해야 합니다.\n" +
                    "(Google Cloud Console > 사용자 인증 정보 > OAuth 클라이언트 ID, 유형: 데스크톱 앱)");
            }

            return new GoogleAuthService(clientId, clientSecret);
        }

        private static bool IsMissing(string value)
        {
            return string.IsNullOrWhiteSpace(value) || value.StartsWith("YOUR_", StringComparison.Ordinal);
        }

        /// <summary>
        /// 브라우저에서 Google 로그인을 진행하고, 완료되면 사용자 정보를 반환합니다.
        /// </summary>
        public async Task<GoogleLoginResult> SignInAsync(CancellationToken cancellationToken)
        {
            string state = RandomBase64Url(32);
            string codeVerifier = RandomBase64Url(32);
            string codeChallenge = Base64Url(Sha256(codeVerifier));
            string redirectUri = string.Format("http://127.0.0.1:{0}/", GetUnusedPort());

            using (var listener = new HttpListener())
            {
                listener.Prefixes.Add(redirectUri);
                listener.Start();

                string authorizationUrl = AuthorizationEndpoint +
                    "?response_type=code" +
                    "&scope=" + Uri.EscapeDataString(Scopes) +
                    "&redirect_uri=" + Uri.EscapeDataString(redirectUri) +
                    "&client_id=" + Uri.EscapeDataString(_clientId) +
                    "&state=" + state +
                    "&code_challenge=" + codeChallenge +
                    "&code_challenge_method=S256" +
                    "&prompt=select_account";

                Process.Start(new ProcessStartInfo(authorizationUrl) { UseShellExecute = true });

                HttpListenerContext context;
                using (cancellationToken.Register(() => listener.Stop()))
                {
                    try
                    {
                        context = await listener.GetContextAsync().ConfigureAwait(false);
                    }
                    catch (Exception) when (cancellationToken.IsCancellationRequested)
                    {
                        throw new OperationCanceledException(cancellationToken);
                    }
                }

                var query = context.Request.QueryString;
                string error = query["error"];
                string code = query["code"];
                bool stateMatches = query["state"] == state;
                bool success = error == null && code != null && stateMatches;

                await WriteBrowserResponseAsync(context.Response, success).ConfigureAwait(false);

                if (error != null)
                {
                    throw new GoogleAuthException(error == "access_denied"
                        ? "Google 로그인이 취소되었습니다."
                        : "Google 인증 오류: " + error);
                }
                if (!stateMatches)
                {
                    throw new GoogleAuthException("잘못된 인증 응답입니다(state 불일치). 다시 시도해 주세요.");
                }
                if (code == null)
                {
                    throw new GoogleAuthException("인증 코드를 받지 못했습니다.");
                }

                TokenResponse token = await ExchangeCodeAsync(code, codeVerifier, redirectUri, cancellationToken).ConfigureAwait(false);
                GoogleUser user = await GetUserInfoAsync(token.AccessToken, cancellationToken).ConfigureAwait(false);
                return new GoogleLoginResult(user, token.AccessToken);
            }
        }

        /// <summary>
        /// 액세스 토큰을 폐기합니다. 실패해도 로그아웃 흐름은 계속되도록 예외를 던지지 않습니다.
        /// </summary>
        public async Task SignOutAsync(string accessToken)
        {
            if (string.IsNullOrEmpty(accessToken))
            {
                return;
            }

            try
            {
                var body = new FormUrlEncodedContent(new Dictionary<string, string> { { "token", accessToken } });
                using (await Http.PostAsync(RevokeEndpoint, body).ConfigureAwait(false)) { }
            }
            catch (HttpRequestException)
            {
                // 토큰은 어차피 만료되므로 무시합니다.
            }
        }

        private async Task<TokenResponse> ExchangeCodeAsync(string code, string codeVerifier, string redirectUri, CancellationToken cancellationToken)
        {
            var body = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                { "code", code },
                { "client_id", _clientId },
                { "client_secret", _clientSecret },
                { "redirect_uri", redirectUri },
                { "code_verifier", codeVerifier },
                { "grant_type", "authorization_code" },
            });

            using (HttpResponseMessage response = await Http.PostAsync(TokenEndpoint, body, cancellationToken).ConfigureAwait(false))
            {
                string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    throw new GoogleAuthException("토큰 발급에 실패했습니다: " + json);
                }
                return Deserialize<TokenResponse>(json);
            }
        }

        private static async Task<GoogleUser> GetUserInfoAsync(string accessToken, CancellationToken cancellationToken)
        {
            using (var request = new HttpRequestMessage(HttpMethod.Get, UserInfoEndpoint))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                using (HttpResponseMessage response = await Http.SendAsync(request, cancellationToken).ConfigureAwait(false))
                {
                    string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        throw new GoogleAuthException("사용자 정보를 가져오지 못했습니다: " + json);
                    }
                    return Deserialize<GoogleUser>(json);
                }
            }
        }

        private static async Task WriteBrowserResponseAsync(HttpListenerResponse response, bool success)
        {
            string message = success
                ? "로그인이 완료되었습니다. 이 창을 닫고 앱으로 돌아가세요."
                : "로그인에 실패했습니다. 앱으로 돌아가 다시 시도해 주세요.";
            string html =
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>TODO_TEST</title></head>" +
                "<body style=\"font-family:'Segoe UI',sans-serif;text-align:center;padding-top:80px;color:#202124\">" +
                "<h2>" + message + "</h2></body></html>";

            byte[] buffer = Encoding.UTF8.GetBytes(html);
            response.ContentType = "text/html; charset=utf-8";
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            response.OutputStream.Close();
        }

        private static T Deserialize<T>(string json)
        {
            var serializer = new DataContractJsonSerializer(typeof(T));
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                return (T)serializer.ReadObject(stream);
            }
        }

        private static int GetUnusedPort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        private static string RandomBase64Url(int byteCount)
        {
            var bytes = new byte[byteCount];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return Base64Url(bytes);
        }

        private static byte[] Sha256(string text)
        {
            using (var sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.ASCII.GetBytes(text));
            }
        }

        private static string Base64Url(byte[] bytes)
        {
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        [DataContract]
        private sealed class TokenResponse
        {
            [DataMember(Name = "access_token")]
            public string AccessToken { get; set; }

            [DataMember(Name = "expires_in")]
            public int ExpiresIn { get; set; }

            [DataMember(Name = "id_token")]
            public string IdToken { get; set; }
        }
    }

    /// <summary>
    /// Google 계정 정보 (OpenID Connect userinfo).
    /// </summary>
    [DataContract]
    public sealed class GoogleUser
    {
        [DataMember(Name = "sub")]
        public string Id { get; set; }

        [DataMember(Name = "name")]
        public string Name { get; set; }

        [DataMember(Name = "email")]
        public string Email { get; set; }

        [DataMember(Name = "picture")]
        public string Picture { get; set; }
    }

    public sealed class GoogleLoginResult
    {
        public GoogleLoginResult(GoogleUser user, string accessToken)
        {
            User = user;
            AccessToken = accessToken;
        }

        public GoogleUser User { get; }

        public string AccessToken { get; }
    }

    public sealed class GoogleAuthException : Exception
    {
        public GoogleAuthException(string message) : base(message) { }
    }
}
