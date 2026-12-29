using Albatross.Mobile.Pages;
using Albatross.Mobile.Services;
using BarcodeScanning;

namespace Albatross.Mobile;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();
        builder
            .UseMauiApp<App>()
            .UseBarcodeScanning()
            .ConfigureFonts(fonts =>
            {
                fonts.AddFont("quantico-regular.ttf", "Quantico");
                fonts.AddFont("quantico-bold.ttf", "QuanticoBold");
            });

        builder.Services.AddSingleton<AppSettings>();
        builder.Services.AddSingleton<ScanHistory>();
        builder.Services.AddSingleton(_ => new HttpClient
        {
            // A full scan (redirect walk, TLS probe, headless browser screenshot, AI) can take a while
            Timeout = TimeSpan.FromSeconds(120)
        });
        builder.Services.AddSingleton<ScanApiClient>();

        builder.Services.AddTransient<ScanPage>();
        builder.Services.AddTransient<HistoryPage>();
        builder.Services.AddTransient<MonitorPage>();
        builder.Services.AddTransient<SettingsPage>();

        return builder.Build();
    }
}
