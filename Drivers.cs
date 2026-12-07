// Embedded BYOVD driver (Lexmark Universal v2 / ACIDDAMAGE / CVE-2021-35449).
// The CAB is embedded as an assembly resource (compiled with: mcs -resource:LMUD1o40.cab,LexmarkCab.cab ...).
static class Drivers
{
    public static byte[] LexmarkCab
    {
        get
        {
            try
            {
                using (var s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("LexmarkCab.cab"))
                {
                    if (s == null) return null;
                    var ms = new System.IO.MemoryStream();
                    s.CopyTo(ms);
                    return ms.ToArray();
                }
            }
            catch { return null; }
        }
    }
}
