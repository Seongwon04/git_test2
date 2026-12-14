using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Windows;
using TODO_TEST.Auth;

namespace TODO_TEST
{
    /// <summary>
    /// Google 로그인 화면
    /// </summary>
    public partial class LoginWindow : Window
    {
        private static readonly TimeSpan LoginTimeout = TimeSpan.FromMinutes(5);

        private CancellationTokenSource _cts;
        private bool _canceledByUser;

        public LoginWindow()
        {
            InitializeComponent();
        }

        private async void GoogleLoginButton_Click(object sender, RoutedEventArgs e)
        {
            GoogleAuthService auth;
            try
            {
                auth = GoogleAuthService.FromConfig();
            }
            catch (InvalidOperationException ex)
            {
                ShowError(ex.Message);
                return;
            }

            _canceledByUser = false;
            _cts = new CancellationTokenSource(LoginTimeout);
            SetBusy(true);

            try
            {
                GoogleLoginResult result = await auth.SignInAsync(_cts.Token);

                // 브라우저에 가려진 앱 창을 다시 앞으로 가져옵니다.
                var main = new MainWindow(auth, result);
                main.Show();
                main.Activate();
                Close();
            }
            catch (OperationCanceledException)
            {
                ShowError(_canceledByUser ? "로그인을 취소했습니다." : "로그인 시간이 초과되었습니다. 다시 시도해 주세요.");
            }
            catch (GoogleAuthException ex)
            {
                ShowError(ex.Message);
            }
            catch (HttpRequestException)
            {
                ShowError("Google 서버에 연결할 수 없습니다. 네트워크를 확인해 주세요.");
            }
            catch (HttpListenerException ex)
            {
                ShowError("로그인 응답을 받을 로컬 포트를 열지 못했습니다: " + ex.Message);
            }
            finally
            {
                _cts.Dispose();
                _cts = null;
                SetBusy(false);
            }
        }

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            _canceledByUser = true;
            _cts?.Cancel();
        }

        protected override void OnClosed(EventArgs e)
        {
            _cts?.Cancel();
            base.OnClosed(e);
        }

        private void SetBusy(bool busy)
        {
            GoogleLoginButton.IsEnabled = !busy;
            BusyPanel.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            if (busy)
            {
                ErrorText.Visibility = Visibility.Collapsed;
            }
        }

        private void ShowError(string message)
        {
            ErrorText.Text = message;
            ErrorText.Visibility = Visibility.Visible;
        }
    }
}
