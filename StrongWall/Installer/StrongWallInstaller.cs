using System.ComponentModel;

namespace StrongWall.Installer
{
    [RunInstaller(true)]
    public class StrongWallInstaller : System.Configuration.Install.Installer
    {
        public StrongWallInstaller()
        {
            this.Installers.Add(new StrongWallServiceInstaller());
        }
    }
}