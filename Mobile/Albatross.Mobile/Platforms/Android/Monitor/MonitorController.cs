using Albatross.Mobile.Services.Monitor;
using Android.Content;
using Android.Net;

namespace Albatross.Mobile.Monitor;

/// <summary>Starts and stops <see cref="ThreatMonitorVpnService"/> from the UI.</summary>
public static class MonitorController
{
    /// <summary>
    /// Asks for VPN permission when needed (a one-time system dialog; it also replaces any other VPN app),
    /// then starts the service. Returns false if the user declined.
    /// </summary>
    public static async Task<bool> StartAsync()
    {
        if (Platform.CurrentActivity is not MainActivity activity) return false;
        MonitorLog.Initialize(ThreatMonitorVpnService.EventLogPath);

        var consent = VpnService.Prepare(activity);
        if (consent is not null && !await activity.RequestVpnConsentAsync(consent)) return false;

        activity.StartService(new Intent(activity, typeof(ThreatMonitorVpnService)).SetAction(ThreatMonitorVpnService.ActionStart));
        return true;
    }

    /// <summary>Re-applies settings (block or alert-only) to a running monitor.</summary>
    public static void Restart()
    {
        if (MonitorLog.Status is MonitorStatus.On or MonitorStatus.Starting) _ = StartAsync();
    }

    public static void Stop()
    {
        var context = Platform.AppContext;
        context.StartService(new Intent(context, typeof(ThreatMonitorVpnService)).SetAction(ThreatMonitorVpnService.ActionStop));
    }
}
