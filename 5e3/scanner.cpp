#include <iostream>
#include <fstream>
#include <filesystem>
#include <unordered_map>
#include <vector>
#include <string>

using namespace std;
namespace fs = std::filesystem;

class Malware {
private:
    unordered_map<string, vector<string>> rules;

public:
    void loadRules(string &rulesFolder) {
        if (!fs::exists(rulesFolder) || !fs::is_directory(rulesFolder)) {
            cout << "Invalid rules folder!\n";
            return;
        }
        for (auto &entry : fs::directory_iterator(rulesFolder)) {
            if (!entry.is_regular_file())
                continue;
            string family = entry.path().stem().string();
            ifstream file(entry.path());
            string rule;
            while (getline(file, rule)) {
                if (!rule.empty()) {
                    rules[family].push_back(rule);
                }
            }
        }
    }
    void scan(string &targetPath) {
        if (fs::is_regular_file(targetPath)) {
            scanFile(targetPath);
        }
        else if (fs::is_directory(targetPath)) {
            for (auto &entry : fs::recursive_directory_iterator(targetPath)) {
                if (entry.is_regular_file()) {
                    scanFile(entry.path().string());
                }
            }
        }
        else {
            cout << "Invalid Path\n";
        }
    }
private:
    void scanFile(string &filePath) {
        ifstream file(filePath, ios::binary);

        if (!file.is_open())
            return;
        string content(
            (istreambuf_iterator<char>(file)),
            istreambuf_iterator<char>()
        );
        bool infected = false;
        for (auto &family : rules) {
            string malwareFamily = family.first;
            for (auto &rule : family.second) {
                if (content.find(rule) != string::npos) {
                    if (!infected) {
                        cout << "FILE : " << filePath << "\n";
                        cout << "STATUS : MALWARE DETECTED";
                        infected = true;
                    }
                    cout << "Family : " << malwareFamily << "\n";
                    cout << "Matched Rule : " << rule << ;
                }
            }
        }
        if (!infected) {
            cout << "SAFE : " << filePath << "\n";
        }
    }
};

int main() {
    string targetPath;
    string rulesFolder;
    cout << "Enter File/Folder Path: ";
    getline(cin, targetPath);

    Malware scanner;
    scanner.loadRules(rulesFolder);
    cout << "\nScanning\n";
    scanner.scan(targetPath);
    cout << "Scan Completed.\n";
    return 0;
}