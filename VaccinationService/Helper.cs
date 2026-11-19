using System;
using System.Diagnostics;
using System.IO;

namespace VaccinationService
{
    internal class Helper
    {
        public static string logPath = System.Environment.GetEnvironmentVariable("PROGRAMDATA") + "\\Logs";
        public static string binPath = System.Environment.GetEnvironmentVariable("PROGRAMDATA") + "\\VaccineBinaries";
        internal static void WriteToLog(string Message)
        {
            if (!Directory.Exists(logPath))
            {
                Directory.CreateDirectory(logPath);
            }
            string filepath = logPath + "\\ServiceLog_" + DateTime.Now.Date.ToShortDateString().Replace('/', '_') + ".txt";
            if (!File.Exists(filepath))
            {
                // Create a file to write to.   
                Process currentProcess = Process.GetCurrentProcess();

                using (StreamWriter sw = File.CreateText(filepath))
                {
                    sw.WriteLine(DateTime.Now.ToShortDateString() + " PID-" + currentProcess.Id.ToString() + ": " + Message);
                }
            }
            else
            {
                bool written = true;
                do
                {
                    try
                    {
                        using (StreamWriter sw = File.AppendText(filepath))
                        {
                            sw.WriteLine(Message);
                        }
                        written = false;
                    }
                    catch (System.IO.IOException ex)
                    {

                        Console.WriteLine(ex);
                    }
                } while (written);
                
            }
        }
    }
}