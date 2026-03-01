#include <iostream>
#include <winsock2.h>
#include <vector>
#include <string>
#include <map>
#include <algorithm>
#include <sstream>
#include <cmath>
#include <cstdlib>
#include <ctime>

#pragma comment(lib, "ws2_32.lib")

using namespace std;

const long long P = 103; 
const long long G = 5;   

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

map<SOCKET, string> client_names;
vector<SOCKET> clients;

string to_lower(string s) {
    transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

void send_to_client(SOCKET s, string msg) {
    send(s, msg.c_str(), msg.length(), 0);
}

DWORD WINAPI handle_client(LPVOID clientSocketParam) {
    SOCKET clientSocket = (SOCKET)clientSocketParam;
    char buffer[1024];
    string username = "";
    
    memset(buffer, 0, 1024);
    int nameBytes = recv(clientSocket, buffer, 1024, 0);
    if (nameBytes <= 0) { closesocket(clientSocket); return 0; }
    
    username = string(buffer);
    client_names[clientSocket] = username;
    cout << "Client Connected: " << username << endl;

    Sleep(100); 
    long long b = 15; 
    long long B = power(G, b, P); 
    string params = "DHKE_PARAMS|" + to_string(P) + "|" + to_string(G) + "|" + to_string(B);
    send_to_client(clientSocket, params);
    
    memset(buffer, 0, 1024);
    int keyBytes = recv(clientSocket, buffer, 1024, 0);
    if (keyBytes <= 0) { closesocket(clientSocket); return 0; }

    try {
        string response = string(buffer);
        size_t split = response.find('|');
        if (split != string::npos) {
            long long A = stoll(response.substr(split + 1));
            long long S = power(A, b, P);
            cout << "DHKE: " << username << " synced (S=" << S << ")" << endl;
            Sleep(50);
            send_to_client(clientSocket, "[SERVER]: Secure Group Key Synced. Chat Ready.");
        }
    } catch (...) {}

    while (true) {
        memset(buffer, 0, 1024);
        int bytesReceived = recv(clientSocket, buffer, 1024, 0);
        
        if (bytesReceived <= 0) {
            cout << username << " disconnected." << endl;
            client_names.erase(clientSocket);
            for (auto it = clients.begin(); it != clients.end(); ) {
                if (*it == clientSocket) it = clients.erase(it);
                else ++it;
            }
            break; 
        }

        string message(buffer);
        cout << "Log: " << message << endl; 

        size_t delimiterPos = message.find("|");
        if (delimiterPos == string::npos) continue;

        string targetName = message.substr(0, delimiterPos);
        string content = message.substr(delimiterPos + 1);

        if (content.find("/users") != string::npos) {
            string userList = "[SERVER]: Online Users: ";
            for (auto const& pair : client_names) userList += pair.second + ", ";
            send_to_client(clientSocket, userList);
            continue;
        }

        if (targetName == "ALL") {
            for (size_t i = 0; i < clients.size(); i++) {
                if (clients[i] != clientSocket) send_to_client(clients[i], content);
            }
        } 
        else {
            bool found = false;
            for (auto const& pair : client_names) {
                if (to_lower(pair.second) == to_lower(targetName)) {
                    send_to_client(pair.first, "[PM]" + content);
                    found = true;
                    break;
                }
            }
            if (!found) {
                string errorMsg = "[SERVER]: Error - User '" + targetName + "' not found.";
                send_to_client(clientSocket, errorMsg);
            }
        }
    }
    closesocket(clientSocket);
    return 0;
}

int main() {
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    SOCKET serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(8080);

    if (bind(serverSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) return 1;
    listen(serverSocket, SOMAXCONN);
    
    cout << "=== INTELLIGENT SERVER RUNNING (Port 8080) ===" << endl;
    cout << "Waiting for connections..." << endl;

    while (true) {
        SOCKET clientSocket = accept(serverSocket, NULL, NULL);
        if (clientSocket != INVALID_SOCKET) {
            clients.push_back(clientSocket);
            CreateThread(NULL, 0, handle_client, (LPVOID)clientSocket, 0, NULL);
        }
    }
    return 0;
}