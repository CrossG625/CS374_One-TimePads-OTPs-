#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>

// Error function used for reporting issues
void error(const char *msg) {
  perror(msg);
  exit(1);
} 

// Set up the address struct for the server socket
void setupAddressStruct(struct sockaddr_in* address, 
                        int portNumber){
 
  // Clear out the address struct
  memset((char*) address, '\0', sizeof(*address)); 

  // The address should be network capable
  address->sin_family = AF_INET;
  // Store the port number
  address->sin_port = htons(portNumber);
  // Allow a client at any address to connect to this server
  address->sin_addr.s_addr = INADDR_ANY;
}

// CONVERT CHAR TO INT
int charToValue(char c) {
    if (c == ' ') {
        return 26;
    }

    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }

    return -1;
}

// CONVERT INT TO CHAR
char valueToChar(int value) {
    if (value == 26) {
        return ' ';
    }

    return 'A' + value;
}


// ENCRYPTION FUNCTION
int encrypt(char *plaintext, char *key,
            char *ciphertext, int length) {

    for (int i = 0; i < length; i++) {

      //convert char to int
        int p = charToValue(plaintext[i]);
        int k = charToValue(key[i]);
      
        if (p < 0 || k < 0) {
            return -1;
        }

        // encrypt with key val using modulo 27
        int encrypted = (p + k) % 27;

        // turn new value into encrypted char
        ciphertext[i] = valueToChar(encrypted);
    }

    ciphertext[length] = '\0';

    return 0;
}

// handleClient function to process each client connection
void handleClient(int connectionSocket) {
    int charsRead;

    char plaintext[100000];
    char key[100000];
    char message[200000];

    // Receive all data from client
    memset(message, '\0', sizeof(message));

    size_t totalReceived = 0;

    // Receive all data
    while (totalReceived < sizeof(message) - 1) {
        charsRead = recv(connectionSocket,
                         message + totalReceived,
                         sizeof(message) - 1 - totalReceived,
                         0);

        if (charsRead < 0) {
            perror("ERROR receiving message");
            return;
        }

        if (charsRead == 0) {
            break;
        }

        totalReceived += charsRead;
    }
    
    // Add null terminator
    message[totalReceived] = '\0';

    // Separate plaintext and key
    char *separator = strchr(message, '\n');

    if (separator == NULL) {
        fprintf(stderr, "ERROR: Invalid message format\n");
        return;
    }

    *separator = '\0';

    // Copy plaintext into its own buffer with null termination
    strncpy(plaintext, message, sizeof(plaintext) - 1);
    plaintext[sizeof(plaintext) - 1] = '\0';

    char *keyStart = separator + 1;

    // Remove trailing newline from key
    keyStart[strcspn(keyStart, "\n")] = '\0';

    // Copy key into its own buffer with null termination
    strncpy(key, keyStart, sizeof(key) - 1);
    key[sizeof(key) - 1] = '\0';

    int plaintextLength = strlen(plaintext);

    if (strlen(key) < plaintextLength) {
        fprintf(stderr, "ERROR: Key is too short\n");
        return;
    }

    char ciphertext[100000];

    int result = encrypt(plaintext, key, ciphertext,
                         plaintextLength);

    if (result == -1) {
        fprintf(stderr, "ERROR: Invalid character\n");
        return;
    }

    // Send ciphertext back
    int totalSent = 0;

    while (totalSent < plaintextLength) {
        charsRead = send(connectionSocket,
                         ciphertext + totalSent,
                         plaintextLength - totalSent,
                         0);

        if (charsRead < 0) {
            perror("ERROR sending ciphertext");
            return;
        }

        if (charsRead == 0) {
            return;
        }

        totalSent += charsRead;
    }
}

int main(int argc, char *argv[]) {

    int connectionSocket;
    int activeChildren = 0;

    struct sockaddr_in serverAddress, clientAddress;
    socklen_t sizeOfClientInfo;

    if (argc < 2) {
        fprintf(stderr, "USAGE: %s port\n", argv[0]);
        exit(1);
    }

    int listenSocket = socket(AF_INET, SOCK_STREAM, 0);

    if (listenSocket < 0) {
        error("ERROR opening socket");
    }

    setupAddressStruct(&serverAddress, atoi(argv[1]));

    if (bind(listenSocket,
             (struct sockaddr *)&serverAddress,
             sizeof(serverAddress)) < 0) {
        error("ERROR on binding");
    }

    // Listen for incoming connections
    if (listen(listenSocket, 5) < 0) {
        error("ERROR on listening");
    }

    while (1) {

        // Reap finished child processes without blocking
        while (waitpid(-1, NULL, WNOHANG) > 0) {
            activeChildren--;
        }

        // Only allow 5 active children at a time
        if (activeChildren >= 5) {

            // Wait until one child finishes
            if (waitpid(-1, NULL, 0) > 0) {
                activeChildren--;
            }

            continue;
        }

        sizeOfClientInfo = sizeof(clientAddress);

        connectionSocket = accept(
            listenSocket,
            (struct sockaddr *)&clientAddress,
            &sizeOfClientInfo
        );

        if (connectionSocket < 0) {
            if (errno == EINTR) {
                continue;
            }

            perror("ERROR on accept");
            continue;
        }

        // Create a child process
        pid_t spawnPid = fork();

        if (spawnPid < 0) {
            perror("ERROR on fork");
            close(connectionSocket);
            continue;
        }

        if (spawnPid == 0) {

            // CHILD PROCESS

            close(listenSocket);

            handleClient(connectionSocket);

            close(connectionSocket);

            // Flush output before exiting
            fflush(NULL);

            _exit(0);

        } else {

            // PARENT PROCESS

            close(connectionSocket);

            activeChildren++;

        }
    }

    close(listenSocket);

    return 0;
}
