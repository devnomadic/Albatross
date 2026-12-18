using System.Globalization;

namespace Albatross.Mobile.Converters;

/// <summary>Small one-way converters used from XAML via x:Static.</summary>
public static class ValueConverters
{
    public static readonly IValueConverter Not = new Func(v => v is not true);
    public static readonly IValueConverter NotNull = new Func(v => v is string s ? !string.IsNullOrWhiteSpace(s) : v is not null);
    public static readonly IValueConverter BoldIfTrue = new Func(v => v is true ? FontAttributes.Bold : FontAttributes.None);
    public static readonly IValueConverter WarningColor = new Func(v => v is true
        ? RiskColorConverter.ForLevel("high")
        : Application.Current?.RequestedTheme == AppTheme.Dark ? Color.FromArgb("#E8ECF1") : Color.FromArgb("#14202B"));

    private sealed class Func(Func<object?, object?> convert) : IValueConverter
    {
        public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => convert(value);
        public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
    }
}
