using System.Net;

namespace Albatross.Services
{
    /// <summary>
    /// Checks IP addresses against CIDR ranges, for IPv4 and IPv6.
    /// </summary>
    public static class IpRange
    {
        /// <summary>
        /// True when the address is inside the range. An invalid range never matches.
        /// </summary>
        /// <param name="ip">Address to check</param>
        /// <param name="cidrRange">Range such as "192.168.1.0/24" or "2001:db8::/32"</param>
        public static bool Contains(IPAddress ip, string cidrRange)
        {
            try
            {
                // Split CIDR range into IP and prefix length
                string[] parts = cidrRange.Split('/');
                if (parts.Length != 2)
                    return false;

                IPAddress networkAddress = IPAddress.Parse(parts[0]);
                int prefixLength = int.Parse(parts[1]);

                // Convert IP addresses to bytes for comparison
                byte[] ipBytes = ip.GetAddressBytes();
                byte[] networkBytes = networkAddress.GetAddressBytes();

                // Check if both IPs are the same version (IPv4 = 4 bytes, IPv6 = 16 bytes)
                if (ipBytes.Length != networkBytes.Length)
                    return false;

                // Validate prefix length based on IP version
                int maxPrefixLength = ipBytes.Length * 8; // 32 for IPv4, 128 for IPv6
                if (prefixLength < 0 || prefixLength > maxPrefixLength)
                    return false;

                // Calculate the number of full bytes and remaining bits to compare
                int numBytes = prefixLength / 8;
                int remainingBits = prefixLength % 8;

                // Compare full bytes
                for (int i = 0; i < numBytes; i++)
                {
                    if (ipBytes[i] != networkBytes[i])
                        return false;
                }

                // Compare remaining bits in the next byte (if any)
                if (remainingBits > 0)
                {
                    // For example, if remainingBits = 5, mask = 11111000 = 0xF8
                    int mask = (0xFF << (8 - remainingBits)) & 0xFF;

                    if ((ipBytes[numBytes] & mask) != (networkBytes[numBytes] & mask))
                        return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error checking CIDR '{cidrRange}': {ex.Message}");
                return false;
            }
        }
    }
}
