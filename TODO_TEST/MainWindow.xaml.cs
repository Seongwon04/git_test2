using System;
using System.Windows;
using System.Windows.Media.Imaging;
using TODO_TEST.Auth;

namespace TODO_TEST
{
    /// <summary>
    /// MainWindow.xaml에 대한 상호 작용 논리
    /// </summary>
    public partial class MainWindow : Window
    {
        private readonly GoogleAuthService _auth;
        private readonly GoogleLoginResult _login;

        public MainWindow(GoogleAuthService auth, GoogleLoginResult login)
        {
            InitializeComponent();
            _auth = auth;
            _login = login;

            GoogleUser user = login.User;
            NameText.Text = user.Name;
            EmailText.Text = user.Email;
            WelcomeText.Text = string.Format("{0}님, 환영합니다!", user.Name ?? user.Email);

            if (Uri.TryCreate(user.Picture, UriKind.Absolute, out Uri pictureUri))
            {
                ProfileImage.ImageSource = new BitmapImage(pictureUri);
            }
        }

        private async void LogoutButton_Click(object sender, RoutedEventArgs e)
        {
            IsEnabled = false;
            await _auth.SignOutAsync(_login.AccessToken);

            new LoginWindow().Show();
            Close();
        }
    }
}
