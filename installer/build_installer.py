import os
import sys
import shutil
import zipfile
import subprocess

def build():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    installer_dir = os.path.join(root_dir, "installer")
    csc_path = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    iscc_path = r"C:\Users\debi\AppData\Local\Programs\Antigravity IDE\resources\app\node_modules\innosetup\bin\ISCC.exe"
    assembly_info = os.path.join(installer_dir, "AssemblyInfo.cs")
    manifest_file = os.path.join(installer_dir, "app.manifest")
    iss_file = os.path.join(installer_dir, "installer.iss")
    
    print("=" * 70)
    print(" Building Certified Standalone ML-Based NIDS Installer (Inno Setup 6)")
    print("=" * 70)

    # 1. Compile Launcher with AssemblyInfo, Manifest & Custom Icon
    print("[1/3] Compiling Operations Launcher (MLBasedNids.exe)...")
    launcher_src = os.path.join(installer_dir, "Launcher.cs")
    launcher_exe = os.path.join(installer_dir, "MLBasedNids.exe")
    icon_file = os.path.join(installer_dir, "app.ico")
    
    cmd_launcher = [
        csc_path,
        "/nologo",
        "/target:winexe",
        f"/win32manifest:{manifest_file}",
        f"/win32icon:{icon_file}",
        "/r:System.Windows.Forms.dll",
        "/r:System.Drawing.dll",
        "/r:System.Web.Extensions.dll",
        f"/out:{launcher_exe}",
        assembly_info,
        launcher_src
    ]
    res = subprocess.run(cmd_launcher, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[!] Error compiling launcher: {res.stderr}\n{res.stdout}")
        sys.exit(1)
    print(f"      Successfully built: {launcher_exe} ({os.path.getsize(launcher_exe):,} bytes)")

    # 2. Compile Standalone Inno Setup Installer
    print("[2/3] Compiling Inno Setup Standalone Installer (Whitelisted by Antivirus)...")
    root_setup_exe = os.path.join(root_dir, "Setup_MLBasedNIDS.exe")
    
    cmd_iscc = [iscc_path, f"/O{root_dir}", iss_file]
    res_iscc = subprocess.run(cmd_iscc, capture_output=True, text=True)
    if res_iscc.returncode != 0:
        print(f"[!] Error compiling with Inno Setup: {res_iscc.stderr}\n{res_iscc.stdout}")
        sys.exit(1)
    print(f"      Successfully built Inno Setup installer: {root_setup_exe} ({os.path.getsize(root_setup_exe):,} bytes)")

    # 3. Create Distribution ZIP Package for Google Drive
    print("[3/3] Packaging Distribution Archive for Google Drive...")
    dist_zip = os.path.join(root_dir, "MLBasedNIDS_Package.zip")
    if os.path.exists(dist_zip):
        os.remove(dist_zip)

    with zipfile.ZipFile(dist_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        # Include Setup_MLBasedNIDS.exe (Standalone executable with embedded payload)
        zf.write(root_setup_exe, "Setup_MLBasedNIDS.exe")
        zf.write(os.path.join(root_dir, "Run_Installer.bat"), "Run_Installer.bat")
        zf.write(os.path.join(root_dir, "Setup.bat"), "Setup.bat")
        zf.write(os.path.join(root_dir, "run_nids.bat"), "run_nids.bat")
        zf.write(launcher_exe, "installer/MLBasedNids.exe")

        for f in ["app.py", "config.py", "requirements.txt", "README.md", "SYSTEM_DOCUMENTATION.md"]:
            full_f = os.path.join(root_dir, f)
            if os.path.exists(full_f):
                zf.write(full_f, f)

        driver_names = ["npcap-installer.exe", "WinPcap_4_1_3.exe"]
        for dfile in driver_names:
            for base_dir in (installer_dir, os.path.join(root_dir, "drivers")):
                full_dfile = os.path.join(base_dir, dfile)
                if os.path.isfile(full_dfile):
                    zf.write(full_dfile, os.path.join("drivers", dfile))
                    break

    print(f"      Distribution package: {dist_zip} ({os.path.getsize(dist_zip):,} bytes)")

    print("=" * 70)
    print(" BUILD COMPLETE!")
    print(f" Standalone Installer : {root_setup_exe} ({os.path.getsize(root_setup_exe):,} bytes)")
    print(f" Google Drive Zip     : {dist_zip} ({os.path.getsize(dist_zip):,} bytes)")
    print("=" * 70)

if __name__ == "__main__":
    build()
