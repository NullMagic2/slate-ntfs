/*
 * Module: tests.windows.prefix_probe
 * Purpose: Exercise drive mappings, file I/O and keyboard input under Win32.
 * Created: 2026-12-03
 * Architecture: The guest launches this program with Wine and Proton and
 * verifies its outputs from Linux.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static const wchar_t window_title[] = L"Slate W35 keyboard probe";
static const wchar_t pending_path[] = L"C:\\Slate-w35.pending";
static const wchar_t save_path[] = L"C:\\Slate-w35.txt";
static const char payload[] = "slate-ntfs win32\r\n";
static const unsigned int payload_size = sizeof(payload) - 1;
static const int window_width = 320;
static const int window_height = 120;
enum probe_status {
    DRIVE_MAPPING_FAILED = 10,
    CREATE_FAILED = 20,
    SHARING_FAILED = 21,
    PUBLICATION_FAILED = 22,
    REOPEN_FAILED = 23,
    CONTENT_FAILED = 24,
    CLASS_FAILED = 30,
    WINDOW_FAILED = 31,
    MESSAGE_FAILED = 32
};

static LRESULT CALLBACK keyboard_probe(HWND window, UINT message, WPARAM key, LPARAM data)
{
    if (message == WM_CHAR && key == L'x') {
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(window, message, key, data);
}

static int write_save(void)
{
    DWORD written;
    char actual[sizeof(payload)];
    HANDLE file = CreateFileW(pending_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return CREATE_FAILED;
    HANDLE conflicting = CreateFileW(pending_path, GENERIC_READ, FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD conflict = GetLastError();
    if (conflicting != INVALID_HANDLE_VALUE) {
        CloseHandle(conflicting);
        CloseHandle(file);
        return SHARING_FAILED;
    }
    BOOL good = conflict == ERROR_SHARING_VIOLATION &&
                WriteFile(file, payload, payload_size, &written, NULL) &&
                written == payload_size && FlushFileBuffers(file);
    CloseHandle(file);
    if (!good || !MoveFileExW(pending_path, save_path, MOVEFILE_REPLACE_EXISTING))
        return PUBLICATION_FAILED;

    file = CreateFileW(L"c:\\slate-W35.Txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return REOPEN_FAILED;
    good = ReadFile(file, actual, sizeof(actual), &written, NULL) &&
           written == payload_size && memcmp(actual, payload, payload_size) == 0;
    CloseHandle(file);
    return good ? 0 : CONTENT_FAILED;
}

int wmain(int argc, wchar_t **argv)
{
    const DWORD drive_c = 1UL << (L'C' - L'A');
    const DWORD drive_z = 1UL << (L'Z' - L'A');
    const DWORD mask = drive_c | drive_z;
    fprintf(stderr, "Win32 probe entered\n");
    if ((GetLogicalDrives() & mask) != mask ||
        GetFileAttributesW(L"Z:\\bin\\busybox") == INVALID_FILE_ATTRIBUTES)
        return DRIVE_MAPPING_FAILED;

    int status = write_save();
    fprintf(stderr, "Win32 save result: %d\n", status);
    if (status || argc < 2 || wcscmp(argv[1], L"keyboard") != 0)
        return status;

    HINSTANCE instance = GetModuleHandleW(NULL);
    WNDCLASSW class = {.lpfnWndProc = keyboard_probe, .hInstance = instance, .lpszClassName = window_title};
    if (!RegisterClassW(&class))
        return CLASS_FAILED;

    HWND window = CreateWindowExW(0, window_title, window_title, WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   CW_USEDEFAULT, CW_USEDEFAULT, window_width, window_height, NULL, NULL, instance, NULL);
    fprintf(stderr, "Win32 window handle: %p\n", (void *)window);
    if (!window)
        return WINDOW_FAILED;
    MSG message;
    BOOL result;
    while ((result = GetMessageW(&message, NULL, 0, 0)) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return result < 0 ? MESSAGE_FAILED : (int)message.wParam;
}
