using System;
using System.Collections.Generic;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Threading.Tasks;

namespace VaccinationService
{
    static class Program
    {
        /// <summary>
        /// The main entry point for the application.
        /// </summary>
        static void Main()
        {
            
            // For testing purposes
            if (Environment.UserInteractive)
            {
                //System.Diagnostics.Debugger.Break();
                string[] args = new string[] { };
                var serviceSimulator = new VaccinationService.VaccineController(); //test();// .RealStart(args);
                serviceSimulator.RealStart(args);
                // for(i = 0 ; i < 5; i++){ OnElapsedTime() }
                serviceSimulator.CleanUp();
                // System.InvalidOperationException
            }
            else
            {
                // This is being controlled and driven by the Service Contoller (sc)
                ServiceBase[] ServicesToRun;
                ServicesToRun = new ServiceBase[]
                {
                new VaccineController()
                };
                ServiceBase.Run(ServicesToRun);
            }

            
        }
    }
}
