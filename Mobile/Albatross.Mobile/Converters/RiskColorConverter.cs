using System.Globalization;

namespace Albatross.Mobile.Converters;

/// <summary>Maps a risk level / finding severity ("critical", "high", ...) to its badge colour.</summary>
public sealed class RiskColorConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => ForLevel(value as string);

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    public static Color ForLevel(string? level)
    {
        var key = level?.ToLowerInvariant() switch
        {
            "critical" => "RiskCritical",
            "high" => "RiskHigh",
            "medium" => "RiskMedium",
            "low" => "RiskLow",
            _ => "RiskInfo"
        };
        return Application.Current?.Resources.TryGetValue(key, out var color) == true && color is Color c ? c : Colors.Gray;
    }
}
