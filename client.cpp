#include <iostream>
#include <winsock2.h>
#include <string>
#include <vector>
#include <algorithm>
#include <sstream>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <iomanip> 

#pragma comment(lib, "ws2_32.lib")

using namespace std;

SOCKET clientSocket; 
string GLOBAL_KEY = ""; 
string CURRENT_MODE = "CAESAR"; 
int CAESAR_SHIFT = 3;
int RAIL_DEPTH = 3;
string MY_NAME = ""; 

long long RSA_N, RSA_E, RSA_D;

long long power(long long base, long long exp, long long mod) {
    long long res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp % 2 == 1) res = (res * base) % mod;
        base = (base * base) % mod;
        exp /= 2;
    }
    return res;
}

long long gcd(long long a, long long b) {
    while (b) {
        a %= b;
        swap(a, b);
    }
    return a;
}

string trim(const string& str) {
    size_t first = str.find_first_not_of(' ');
    if (string::npos == first) return ""; 
    size_t last = str.find_last_not_of(' ');
    return str.substr(first, (last - first + 1));
}

string string_to_hex(const string& input) {
    stringstream ss;
    for (unsigned char c : input) ss << hex << setw(2) << setfill('0') << (int)c;
    return ss.str();
}

string hex_to_string(const string& input) {
    string output;
    if (input.length() % 2 != 0) return input;
    for (size_t i = 0; i < input.length(); i += 2) {
        string byte = input.substr(i, 2);
        char chr = (char)(int)strtol(byte.c_str(), NULL, 16);
        output.push_back(chr);
    }
    return output;
}

string caesar_cipher(string text, int shift, bool encrypt) {
    string result = "";
    if (!encrypt) shift = 26 - shift; 
    int numShift = encrypt ? 3 : 7; 
    for (char &c : text) {
        if (isalpha(c)) {
            char base = isupper(c) ? 'A' : 'a';
            result += char(int(base + (c - base + shift) % 26));
        } else if (isdigit(c)) {
            int val = c - '0';
            int new_val = (val + numShift) % 10;
            result += to_string(new_val);
        } else result += c; 
    }
    return result;
}

string vigenere_cipher(string text, string key, bool encrypt) {
    string result = "";
    int keyIndex = 0;
    int numShift = encrypt ? 3 : 7; 
    for (char &c : text) {
        if (isalpha(c)) {
            char base = isupper(c) ? 'A' : 'a';
            int k = abs((int)key[keyIndex % key.length()]) % 26;
            keyIndex++;
            if (encrypt) result += char(int(base + (c - base + k) % 26));
            else result += char(int(base + (c - base - k + 26) % 26));
        } else if (isdigit(c)) {
            int val = c - '0';
            int new_val = (val + numShift) % 10;
            result += to_string(new_val);
        } else result += c;
    }
    return result;
}

string rail_fence_cipher(string text, int key, bool encrypt) {
    if (key <= 1) return text;
    if (encrypt) {
        char rail[10][1000];
        for (int i=0; i<key; i++) for(int j=0; j<text.length(); j++) rail[i][j] = '\n';
        bool dir_down = false; int row = 0, col = 0;
        for (int i=0; i < text.length(); i++) {
            if (row == 0 || row == key-1) dir_down = !dir_down;
            rail[row][col++] = text[i];
            dir_down ? row++ : row--;
        }
        string result = "";
        for (int i=0; i < key; i++) for (int j=0; j < text.length(); j++) if (rail[i][j] != '\n') result += rail[i][j];
        return result;
    } else {
        char rail[10][1000];
        for (int i=0; i<key; i++) for(int j=0; j<text.length(); j++) rail[i][j] = '\n';
        bool dir_down = false; int row = 0; int col = 0;
        for (int i=0; i < text.length(); i++) {
            if (row == 0) dir_down = true; if (row == key-1) dir_down = false;
            rail[row][col++] = '*';
            dir_down ? row++ : row--;
        }
        int index = 0;
        for (int i=0; i<key; i++) for (int j=0; j<text.length(); j++) if (rail[i][j] == '*' && index < text.length()) rail[i][j] = text[index++];
        string result = ""; row = 0; col = 0;
        for (int i=0; i< text.length(); i++) {
            if (row == 0) dir_down = true; if (row == key-1) dir_down = false;
            if (rail[row][col] != '\n') result += rail[row][col++];
            dir_down ? row++ : row--;
        }
        return result;
    }
}

string des_process(string text, string key, bool encrypt) {
    if (!encrypt) text = hex_to_string(text); 
    string result = text;
    for (size_t i = 0; i < text.length(); i++) {
        char keyChar = key[i % key.length()];
        if (encrypt) result[i] = (text[i] ^ keyChar) + 2; 
        else result[i] = (text[i] - 2) ^ keyChar; 
    }
    if (encrypt) return string_to_hex(result);
    return result;
}

string rc4_cipher(string text, string key) {
    unsigned char S[256]; int i, j = 0, t; string result = "";
    for (i = 0; i < 256; i++) S[i] = i;
    for (i = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length()]) % 256; swap(S[i], S[j]); }
    i = 0; j = 0;
    for (size_t k = 0; k < text.length(); k++) {
        i = (i + 1) % 256; j = (j + S[i]) % 256; swap(S[i], S[j]); t = (S[i] + S[j]) % 256;
        result += (text[k] ^ S[t]);
    }
    return result;
}

string steno_encode(string secret) {
    string words[26] = {
        "Always", "Bring", "Can", "Do", "Every", "For", "Great", "Have", "Is", "Just",
        "Keep", "Like", "Make", "Never", "On", "Put", "Quick", "Run", "See", "Take",
        "Under", "Very", "We", "Xray", "You", "Zoom"
    };
    string cover = "";
    for(char c : secret) {
        if(isalpha(c)) {
            char base = isupper(c) ? 'A' : 'a';
            int idx = (toupper(c) - 'A') % 26;
            cover += words[idx] + " ";
        } else if (c == ' ') cover += ". ";
    }
    return cover;
}

string steno_decode(string cover) {
    string secret = "";
    stringstream ss(cover);
    string word;
    while(ss >> word) {
        if (word == ".") secret += " ";
        else if(word.length() > 0 && isalpha(word[0])) secret += (char)toupper(word[0]);
    }
    return secret;
}

void generate_rsa_keys() {
    long long p_options[] = {61, 53, 47, 43, 41};
    long long q_options[] = {59, 37, 31, 29, 23};
    
    long long p = p_options[rand() % 5];
    long long q = q_options[rand() % 5];
    
    RSA_N = p * q;
    long long phi = (p - 1) * (q - 1);
    
    RSA_E = 3; 
    while (gcd(RSA_E, phi) != 1) RSA_E += 2;
    
    long long k = 1;
    while (true) {
        k += phi;
        if (k % RSA_E == 0) {
            RSA_D = k / RSA_E;
            break;
        }
    }
    cout << ">>> [SYSTEM]: RSA Keys Generated. (Public: " << RSA_E << "," << RSA_N << ") (Private: " << RSA_D << ")" << endl;
}

long long simple_hash(string msg) {
    long long sum = 0;
    for (char c : msg) sum += (int)c;
    return sum % RSA_N;
}

void clear_line() { 
    cout << "\r                                                                                \r"; 
}

void print_help() {
    cout << "\n=============== QUICK HELP GUIDE ===============" << endl;
    cout << "1. BROADCAST: Just type a message and hit Enter." << endl;
    cout << "2. WHISPER:   Type '@Name: Message'" << endl;
    cout << "3. SWITCH:    Use hotkeys /1 through /7." << endl;
    cout << "   [C] Caesar | [D] DES | [V] Vigenere | [R] RailFence | [4] RC4" << endl;
    cout << "   [S] Steganography | [7] RSA Digital Signature" << endl;
    cout << "================================================" << endl;
}

void set_mode(int id) {
    if (id == 1) CURRENT_MODE = "CAESAR";
    else if (id == 2) CURRENT_MODE = "DES";
    else if (id == 3) CURRENT_MODE = "VIGENERE";
    else if (id == 4) CURRENT_MODE = "RAILFENCE";
    else if (id == 5) CURRENT_MODE = "RC4";
    else if (id == 6) CURRENT_MODE = "STEGANO"; 
    else if (id == 7) CURRENT_MODE = "RSA_SIG"; 
    cout << ">>> SYSTEM: Encryption set to " << CURRENT_MODE << " <<<" << endl;
}

DWORD WINAPI receive_messages(LPVOID lpParam) {
    char buffer[1024];
    while (true) {
        memset(buffer, 0, 1024);
        int bytesReceived = recv(clientSocket, buffer, 1024, 0);
        if (bytesReceived <= 0) break;

        Sleep(50); 

        string pkg = string(buffer);
        string msg = "";
        bool isPrivate = false;

        if (pkg.substr(0, 4) == "[PM]") {
            isPrivate = true;
            pkg = pkg.substr(4);
            Beep(750, 300);
        }

        string tag = pkg.substr(0, 3);
        string content = pkg.substr(3);

        if (tag == "[C]") msg = caesar_cipher(content, CAESAR_SHIFT, false);
        else if (tag == "[D]") msg = des_process(content, GLOBAL_KEY, false);
        else if (tag == "[V]") msg = vigenere_cipher(content, GLOBAL_KEY, false);
        else if (tag == "[R]") msg = rail_fence_cipher(content, RAIL_DEPTH, false);
        else if (tag == "[4]") {
            string raw = hex_to_string(content);
            msg = rc4_cipher(raw, GLOBAL_KEY);
        }
        else if (tag == "[S]") {
            string hidden = steno_decode(content);
            msg = "\n [COVER TEXT]: " + content + "\n" + 
                  "    >>> [SECRET DECODED]: " + hidden + "\n";
        }
        else if (tag == "[7]") {
            size_t p1 = content.find('|');
            size_t p2 = content.find('|', p1+1);
            size_t p3 = content.find('|', p2+1);
            
            if (p1 != string::npos && p2 != string::npos && p3 != string::npos) {
                string actualMsg = content.substr(0, p1);
                long long sig = stoll(content.substr(p1+1, p2-(p1+1)));
                long long senderN = stoll(content.substr(p2+1, p3-(p2+1)));
                long long senderE = stoll(content.substr(p3+1));
                
                long long checkHash = power(sig, senderE, senderN);
                long long msgHash = 0;
                for(char c : actualMsg) msgHash += (int)c;
                msgHash %= senderN;

                msg = actualMsg + "\n    [SECURE]: Digital Signature Verified (Integrity Confirmed).";
                if (checkHash != msgHash) msg = actualMsg + "\n    [WARNING]: SIGNATURE VERIFICATION FAILED! (Tampered)";
            } else msg = content;
        }
        else msg = pkg; 

        clear_line();
        if (isPrivate) cout << ">>> PRIVATE MSG: " << msg << " <<<" << endl;
        else cout << msg << endl;
        
        cout << "You: "; cout.flush();
    }
    return 0;
}

int main() {
    srand(time(0)); 
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    clientSocket = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(8080);
    serverAddr.sin_addr.s_addr = inet_addr("127.0.0.1"); 
    if (connect(clientSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) return 1;

    system("cls"); 
    cout << "=== SECURE CHAT v10.6 (RSA Enterprise) ===" << endl;
    
    generate_rsa_keys();
    
    cout << "Enter your Username: ";
    getline(cin, MY_NAME);
    
    send(clientSocket, MY_NAME.c_str(), MY_NAME.length(), 0);
    Sleep(300); 

    char buffer[1024];
    memset(buffer, 0, 1024);
    recv(clientSocket, buffer, 1024, 0);
    string params_str(buffer);
    
    if (params_str.find("DHKE_PARAMS") != string::npos) {
        try {
            string content = params_str.substr(params_str.find("DHKE_PARAMS") + 11);
            if(content[0]=='|') content = content.substr(1);
            stringstream ss(content); 
            string p_str, g_str, b_str;
            getline(ss, p_str, '|'); getline(ss, g_str, '|'); getline(ss, b_str);
            
            long long P = stoll(p_str);
            long long G = stoll(g_str);
            long long B = stoll(b_str);
            
            long long a = 6; 
            long long A = power(G, a, P);
            string A_pub = "CLIENT_PUB|" + to_string(A);
            send(clientSocket, A_pub.c_str(), A_pub.length(), 0);
            
            long long S = power(B, a, P);
            GLOBAL_KEY = to_string(S) + "GROUP_SECURE_KEY"; 
        } catch (...) { cout << "DHKE Error." << endl; return 1; }
    } else { cout << "Handshake Failed." << endl; return 1; }

    system("cls");
    cout << "=== DHKE Secure Connection Established ===" << endl;
    cout << "Select Initial Encryption Algorithm:" << endl;
    cout << "1. Caesar (Basic)" << endl;
    cout << "2. DES (Block Simulation)" << endl;
    cout << "3. Vigenere (Poly)" << endl;
    cout << "4. Rail Fence (Transposition)" << endl;
    cout << "5. RC4 (Stream)" << endl;
    cout << "6. Steganography (Hidden Text)" << endl;
    cout << "7. RSA Digital Signature (Enterprise)" << endl;
    
    int startChoice = 0;
    string choiceInput;

    while (true) {
        cout << "Choice (1-7): ";
        getline(cin, choiceInput);
        if (choiceInput.length() == 1 && isdigit(choiceInput[0])) {
            startChoice = stoi(choiceInput); 
            if (startChoice >= 1 && startChoice <= 7) break; 
        }
        cout << ">>> [ERROR] Invalid Input. Please enter a number between 1 and 7." << endl;
    }

    set_mode(startChoice);

    system("cls");
    cout << "Welcome, " << MY_NAME << "! You are currently using " << CURRENT_MODE << "." << endl;
    print_help();
    CreateThread(NULL, 0, receive_messages, NULL, 0, NULL);
    cout << "You: ";

    while (true) {
        string input;
        getline(cin, input);
        if (input == "exit") break;
        
        if (input.size() > 0 && input[0] == '/') {
            if (input == "/1") set_mode(1); 
            else if (input == "/2") set_mode(2);
            else if (input == "/3") set_mode(3);
            else if (input == "/4") set_mode(4);
            else if (input == "/5") set_mode(5);
            else if (input == "/6") set_mode(6);
            else if (input == "/7") set_mode(7);
            else if (input == "/help") print_help();
            else if (input == "/users") {
                string packet = string("ALL") + "|/users";
                send(clientSocket, packet.c_str(), packet.length(), 0);
            }
            else cout << ">>> Unknown Command." << endl;
            cout << "You: ";
            continue;
        }
        
        string target = "ALL";
        string msgContent = input;
        
        if (input.size() > 0 && input[0] == '@') {
            size_t colonPos = input.find(':');
            if (colonPos == string::npos) { 
                cout << ">>> [ERROR]: Invalid Format. Usage: @Name: Message" << endl; 
                cout << "You: "; continue; 
            }
            target = trim(input.substr(1, colonPos - 1)); 
            msgContent = trim(input.substr(colonPos + 1)); 
        }

        string encryptedPayload;
        string fullMsg = MY_NAME + ": " + msgContent; 

        if (CURRENT_MODE == "CAESAR") encryptedPayload = "[C]" + caesar_cipher(fullMsg, CAESAR_SHIFT, true);
        else if (CURRENT_MODE == "DES") encryptedPayload = "[D]" + des_process(fullMsg, GLOBAL_KEY, true);
        else if (CURRENT_MODE == "VIGENERE") encryptedPayload = "[V]" + vigenere_cipher(fullMsg, GLOBAL_KEY, true);
        else if (CURRENT_MODE == "RAILFENCE") encryptedPayload = "[R]" + rail_fence_cipher(fullMsg, RAIL_DEPTH, true);
        else if (CURRENT_MODE == "RC4") {
            string raw = rc4_cipher(fullMsg, GLOBAL_KEY);
            encryptedPayload = "[4]" + string_to_hex(raw);
        }
        else if (CURRENT_MODE == "STEGANO") {
            encryptedPayload = "[S]" + steno_encode(msgContent); 
        }
        else if (CURRENT_MODE == "RSA_SIG") {
            long long msgHash = simple_hash(fullMsg);
            long long signature = power(msgHash, RSA_D, RSA_N);
            encryptedPayload = "[7]" + fullMsg + "|" + to_string(signature) + "|" + to_string(RSA_N) + "|" + to_string(RSA_E);
        }

        string finalPacket = target + "|" + encryptedPayload;
        send(clientSocket, finalPacket.c_str(), finalPacket.length(), 0);
        
        if (target != "ALL") cout << "(Whisper to " << target << "): " << msgContent << endl;
        cout << "You: ";
    }
    closesocket(clientSocket);
    WSACleanup();
    return 0;
}