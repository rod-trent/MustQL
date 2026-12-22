using System.Diagnostics;

class App
{
    static void Search(string unused)
    {
        var q = Request.QueryString["q"];
        Process.Start(q);
    }
}
