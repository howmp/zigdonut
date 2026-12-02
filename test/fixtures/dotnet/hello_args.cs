using System;

public static class HelloArgs
{
    public static void Main(string[] args)
    {
        Console.WriteLine("hello: " + string.Join("|", args) + " count=" + args.Length);
    }
}
