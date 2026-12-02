#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shlobj.h>
#include <sddl.h>
#include <shellapi.h>

#include <string>

namespace {
constexpr unsigned kPackageResource = 101;

std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR path = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &path))) return {};
    std::wstring folder(path);
    CoTaskMemFree(path);
    return folder;
}

std::wstring StageDirectory() {
    std::wstring directory = KnownFolder(FOLDERID_ProgramFiles);
    if (directory.empty()) return {};
    GUID id{};
    wchar_t name[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, name, ARRAYSIZE(name))) return {};
    directory += L"\\RDGen-Setup-";
    directory += name;

    // Keep the package and verbose log private. Never execute an MSI from a
    // user-writable staging directory after this process has been elevated.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return {};
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(directory.c_str(), &security);
    LocalFree(descriptor);
    return created ? directory : std::wstring{};
}

bool WritePackage(const std::wstring& path) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(kPackageResource), RT_RCDATA);
    if (!resource) return false;
    HGLOBAL loaded = LoadResource(nullptr, resource);
    const void* bytes = loaded ? LockResource(loaded) : nullptr;
    const DWORD size = SizeofResource(nullptr, resource);
    if (!bytes || !size) return false;

    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL result = WriteFile(file, bytes, size, &written, nullptr);
    CloseHandle(file);
    return result && written == size;
}

std::wstring ReadProductName(const std::wstring& package) {
    MSIHANDLE database = 0, view = 0, row = 0;
    wchar_t name[128]{};
    DWORD length = ARRAYSIZE(name);
    const bool read = MsiOpenDatabaseW(package.c_str(), MSIDBOPEN_READONLY, &database) == ERROR_SUCCESS
        && MsiDatabaseOpenViewW(database, L"SELECT `Value` FROM `Property` WHERE `Property`='ProductName'", &view) == ERROR_SUCCESS
        && MsiViewExecute(view, 0) == ERROR_SUCCESS
        && MsiViewFetch(view, &row) == ERROR_SUCCESS
        && MsiRecordGetStringW(row, 1, name, &length) == ERROR_SUCCESS;
    if (row) MsiCloseHandle(row);
    if (view) MsiCloseHandle(view);
    if (database) MsiCloseHandle(database);
    return read ? name : L"";
}

bool IsPlainPath(const std::wstring& path, bool directory) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
        && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

bool CanMigrateLegacy(const std::wstring& product) {
    if (product.empty() || product.find_first_of(L"\\/:") != std::wstring::npos) return false;
    const std::wstring programs = KnownFolder(FOLDERID_ProgramFiles);
    if (programs.empty()) return false;
    const std::wstring expectedDir = programs + L"\\" + product;
    const std::wstring exe = expectedDir + L"\\" + product + L".exe";
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + product;
    constexpr DWORD view = RRF_SUBKEY_WOW6464KEY;
    DWORD installer = 1;
    DWORD size = sizeof(installer);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"WindowsInstaller", view | RRF_RT_REG_DWORD,
                     nullptr, &installer, &size) != ERROR_SUCCESS || installer != 0) return false;
    wchar_t location[MAX_PATH]{};
    size = sizeof(location);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"InstallLocation", view | RRF_RT_REG_SZ,
                     nullptr, location, &size) != ERROR_SUCCESS) return false;
    const std::wstring configured(location);
    return (_wcsicmp(configured.c_str(), expectedDir.c_str()) == 0 ||
            _wcsicmp(configured.c_str(), (expectedDir + L"\\").c_str()) == 0)
        && IsPlainPath(expectedDir, true) && IsPlainPath(exe, false);
}

void RemoveLegacyStartupShortcut(const std::wstring& product) {
    const std::wstring startup = KnownFolder(FOLDERID_CommonStartup);
    if (!startup.empty()) DeleteFileW((startup + L"\\" + product + L" Tray.lnk").c_str());
}

void ShowFailure(UINT code, const std::wstring& log) {
    std::wstring message = L"安装未完成。错误代码 " + std::to_wstring(code) + L"。";
    if (code == ERROR_INSTALL_ALREADY_RUNNING) {
        message += L"\n请等其他安装结束后重试。";
    } else if (code == ERROR_INSTALL_FAILURE) {
        message += L"\n如电脑上还有旧版自安装 EXE，请先备份配置，再从“已安装的应用”卸载旧版后重试。";
        message += L"\n如日志显示后台服务启动失败，请检查 Windows 服务和安全软件的记录。";
    }
    if (!log.empty()) message += L"\n\n安装日志：\n" + log;
    MessageBoxW(nullptr, message.c_str(), L"RDGen 安装", MB_OK | MB_ICONERROR);
}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return ERROR_INVALID_PARAMETER;
    const bool silentErrors = argc == 2 && _wcsicmp(argv[1], L"/quiet") == 0;
    LocalFree(argv);
    if (argc != 1 && !silentErrors) return ERROR_INVALID_PARAMETER;

    const std::wstring directory = StageDirectory();
    if (directory.empty()) {
        if (!silentErrors) ShowFailure(ERROR_ACCESS_DENIED, {});
        return ERROR_ACCESS_DENIED;
    }
    const std::wstring package = directory + L"\\client.msi";
    const std::wstring log = directory + L"\\install.log";
    UINT result = ERROR_INSTALL_PACKAGE_OPEN_FAILED;
    if (WritePackage(package)) {
        const std::wstring product = ReadProductName(package);
        const bool migrateLegacy = CanMigrateLegacy(product);
        MsiSetInternalUI(INSTALLUILEVEL_NONE, nullptr);
        MsiEnableLogW(INSTALLLOGMODE_VERBOSE | INSTALLLOGMODE_EXTRADEBUG | INSTALLLOGMODE_ERROR |
                      INSTALLLOGMODE_WARNING | INSTALLLOGMODE_INFO | INSTALLLOGMODE_ACTIONSTART |
                      INSTALLLOGMODE_ACTIONDATA | INSTALLLOGMODE_FATALEXIT | INSTALLLOGMODE_COMMONDATA |
                      INSTALLLOGMODE_OUTOFDISKSPACE | INSTALLLOGMODE_RESOLVESOURCE | INSTALLLOGMODE_PROPERTYDUMP,
                      log.c_str(), 0);
        const wchar_t* options = migrateLegacy
            ? L"REBOOT=ReallySuppress LAUNCH_TRAY_APP=N RDGEN_LEGACY_MIGRATION=1 REINSTALLMODE=amus"
            : L"REBOOT=ReallySuppress LAUNCH_TRAY_APP=N";
        result = MsiInstallProductW(package.c_str(), options);
        MsiEnableLogW(0, nullptr, 0);
        if (migrateLegacy && (result == ERROR_SUCCESS || result == ERROR_SUCCESS_REBOOT_REQUIRED)) {
            RemoveLegacyStartupShortcut(product);
        }
    }
    DeleteFileW(package.c_str());
    if (result == ERROR_SUCCESS || result == ERROR_SUCCESS_REBOOT_REQUIRED) {
        DeleteFileW(log.c_str());
        RemoveDirectoryW(directory.c_str());
    } else {
        const bool logged = GetFileAttributesW(log.c_str()) != INVALID_FILE_ATTRIBUTES;
        if (!logged) RemoveDirectoryW(directory.c_str());
        if (!silentErrors) ShowFailure(result, logged ? log : std::wstring{});
    }
    return result;
}
