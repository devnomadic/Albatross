using Albatross.Mobile.Monitor;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;

namespace Albatross.Mobile;

[Activity(Theme = "@style/Maui.SplashTheme", MainLauncher = true, LaunchMode = LaunchMode.SingleTop,
    ScreenOrientation = ScreenOrientation.Portrait,
    ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode |
                           ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public class MainActivity : MauiAppCompatActivity
{
    private const int VpnConsentRequest = 0x5650;
    private TaskCompletionSource<bool>? _vpnConsent;

    /// <summary>Shows the system "connection request" dialog for the VPN and waits for the answer.</summary>
    public Task<bool> RequestVpnConsentAsync(Intent consent)
    {
        _vpnConsent?.TrySetResult(false);
        _vpnConsent = new TaskCompletionSource<bool>();
        StartActivityForResult(consent, VpnConsentRequest);
        return _vpnConsent.Task;
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);
        if (requestCode == VpnConsentRequest) _vpnConsent?.TrySetResult(resultCode == Result.Ok);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        OpenRequestedTab(Intent);
    }

    protected override void OnNewIntent(Intent? intent)
    {
        base.OnNewIntent(intent);
        OpenRequestedTab(intent);
    }

    /// <summary>Monitor notifications open the app on the Monitor tab.</summary>
    private static void OpenRequestedTab(Intent? intent)
    {
        if (intent?.GetStringExtra(MonitorIntents.ExtraOpenTab) is not { } tab) return;
        intent.RemoveExtra(MonitorIntents.ExtraOpenTab);
        Microsoft.Maui.Controls.Application.Current?.Dispatcher.Dispatch(async () =>
        {
            // The shell may not exist yet on a cold start; it's created right after OnCreate
            for (var i = 0; i < 20 && Shell.Current is null; i++) await Task.Delay(100);
            if (Shell.Current is not null) await Shell.Current.GoToAsync($"//{tab}");
        });
    }
}
