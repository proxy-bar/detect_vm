// detect_vm (advanced_2)
// Расширенный детектор виртуализации и sandbox-анализаторов
// Проверяет QEMU, KVM, VMware, VirtualBox, Hyper-V, Cuckoo, Joe Sandbox, Any.Run
// и дополнительные источники: /proc/scsi/scsi, PCI-устройства

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cpuid.h>
#include <stdbool.h>

#define MAX_SCORE 400  // условный максимум для 100%
#define BUF_SIZE 4096

int score = 0;
bool sandbox_detected = false;

//  баллы
void add_score(int points, bool *already_added) {
    if (!*already_added) {
        score += points;
        *already_added = true;
    }
}

// из файла в буфер
bool read_file(const char *path, char *buf, size_t buf_size) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t r = fread(buf, 1, buf_size - 1, f);
    buf[r] = '\0';
    fclose(f);
    return true;
}

// Поиск подстроки
bool search_in_file(const char *path, const char *needle) {
    char buf[BUF_SIZE];
    if (!read_file(path, buf, sizeof(buf))) return false;
    return strstr(buf, needle) != NULL;
}

// чекаем сPUID на hypervisor bit
bool check_hypervisor_bit() {
    unsigned int eax, ebx, ecx, edx;
    if (!__get_cpuid_max(0, NULL)) return false;
    __cpuid(1, eax, ebx, ecx, edx);
    return (ecx >> 31) & 1;
}

// Выхватываем строки vendor из CPUID
void get_cpuid_vendor(char *vendor) {
    unsigned int eax, ebx, ecx, edx;
    __cpuid(0, eax, ebx, ecx, edx);
    memcpy(vendor + 0, &ebx, 4);
    memcpy(vendor + 4, &edx, 4);
    memcpy(vendor + 8, &ecx, 4);
    vendor[12] = '\0';
}

void detect_vm() {
    bool cpuid_flag_added = false;
    bool vendor_flag_added = false;
    bool sys_vendor_added = false;
    bool scsi_flag_added = false;
    bool pci_flag_added = false;
    bool dmesg_flag_added = false;

    // CPUID hypervisor bшit
    if (check_hypervisor_bit()) {
        printf("[*] Hypervisor bit set in CPUID\n");
        add_score(50, &cpuid_flag_added);
    }

    //  cpuid vendor
    char vendor[13];
    get_cpuid_vendor(vendor);
    if (strstr(vendor, "KVM") || strstr(vendor, "VMware") || strstr(vendor, "VBox") || strstr(vendor, "Microsoft")) {
        printf("[+] Found %s in CPUID vendor\n", vendor);
        add_score(60, &vendor_flag_added);
    }

    //       /sys/class/dmi/id/sys_vendor
    if (search_in_file("/sys/class/dmi/id/sys_vendor", "QEMU") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "VMware") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "VirtualBox") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "Microsoft")) {
        printf("[+] Found virtualization vendor in /sys/class/dmi/id/sys_vendor\n");
        add_score(50, &sys_vendor_added);
    }

    //  /proc/cpuinfo
    if (search_in_file("/proc/cpuinfo", "hypervisor")) {
        printf("[*] Hypervisor flag in /proc/cpuinfo\n");
        add_score(40, &cpuid_flag_added);
    }
    if (search_in_file("/proc/cpuinfo", "QEMU") || search_in_file("/proc/cpuinfo", "VMware") ||
        search_in_file("/proc/cpuinfo", "VirtualBox")) {
        printf("[+] Found VM vendor string in /proc/cpuinfo\n");
        add_score(40, &vendor_flag_added);
    }

    //  /proc/scsi/scsi
    if (search_in_file("/proc/scsi/scsi", "QEMU") ||
        search_in_file("/proc/scsi/scsi", "VMware") ||
        search_in_file("/proc/scsi/scsi", "VBOX")) {
        printf("[+] Found Virtual Disk in /proc/scsi/scsi\n");
        add_score(50, &scsi_flag_added);
    }

    // lspci
    FILE *pci = popen("lspci 2>/dev/null", "r");
    if (pci) {
        char line[256];
        while (fgets(line, sizeof(line), pci)) {
            if (strstr(line, "VMware") || strstr(line, "VirtualBox") || strstr(line, "QEMU") || strstr(line, "Red Hat")) {
                printf("[+] Found VM-related PCI device: %s", line);
                add_score(50, &pci_flag_added);
                break;
            }
        }
        pclose(pci);
    }

    // dmesg
    FILE *dm = popen("dmesg 2>/dev/null", "r");
    if (dm) {
        char line[256];
        while (fgets(line, sizeof(line), dm)) {
            if (strstr(line, "QEMU") || strstr(line, "KVM") || strstr(line, "VMware") || strstr(line, "VirtualBox")) {
                printf("[+] Found VM vendor in dmesg\n");
                add_score(40, &dmesg_flag_added);
                break;
            }
            // песок
            if (strstr(line, "Cuckoo") || strstr(line, "Joe Sandbox") || strstr(line, "Any.Run")) {
                printf("[!] Possible sandbox detected: %s", line);
                sandbox_detected = true;
                add_score(80, &dmesg_flag_added);
                break;
            }
        }
        pclose(dm);
    }

    // песок в /proc/cpuinfo и sys_vendor
    if (search_in_file("/proc/cpuinfo", "Cuckoo") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "Cuckoo") ||
        search_in_file("/proc/cpuinfo", "Joe Sandbox") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "Joe Sandbox") ||
        search_in_file("/proc/cpuinfo", "Any.Run") ||
        search_in_file("/sys/class/dmi/id/sys_vendor", "Any.Run")) {
        printf("[!] Sandbox signature detected\n");
        sandbox_detected = true;
        score += 80;
    }
}

int main() {
    printf("=== Advanced VM/Sandbox Detector v2 ===\n");
    detect_vm();

    if (score > MAX_SCORE) score = MAX_SCORE;
    int confidence = (score * 100) / MAX_SCORE;
    printf("\nScore: %d (Confidence: %d%%)\n", score, confidence);

    if (sandbox_detected)
        printf("[!] Environment is likely a sandbox\n");

    if (confidence < 30)
        printf("Environment: Probably bare metal\n");
    else if (confidence < 60)
        printf("Environment: Possibly virtualized\n");
    else
        printf("Environment: Likely virtualized\n");

    return 0;
}
