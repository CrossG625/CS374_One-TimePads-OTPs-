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


// DECRYPTION FUNCTION
int decrypt(char *ciphertext, char *key,
            char *plaintext, int length) {

    for (int i = 0; i < length; i++) {

      //convert char to int
        int p = charToValue(ciphertext[i]);
        int k = charToValue(key[i]);
      
        if (p < 0 || k < 0) {
            return -1;
        }

        // decrypt with key val using modulo 27
        int decrypted = (p - k + 27) % 27;

        // turn new value into decrypted char
        plaintext[i] = valueToChar(decrypted);
    }

    plaintext[length] = '\0';

    return 0;
}

// // handleClient function to process each client connection
void handleClient(int connectionSocket) {

    int charsRead;

    char ciphertext[100000];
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

    // Separate ciphertext and key
    char *separator = strchr(message, '\n');

    if (separator == NULL) {
        fprintf(stderr, "ERROR: Invalid message format\n");
        return;
    }

    *separator = '\0';

    // Copy ciphertext into its own buffer with null termination
    strncpy(ciphertext, message, sizeof(ciphertext) - 1);

    ciphertext[sizeof(ciphertext) - 1] = '\0';

    char *keyStart = separator + 1;

    // Remove trailing newline from key
    keyStart[strcspn(keyStart, "\n")] = '\0';

    // Copy key into its own buffer with null termination
    strncpy(key, keyStart, sizeof(key) - 1);
    key[sizeof(key) - 1] = '\0';

    // Display received information
    printf("Ciphertext: %s\n", ciphertext);
    printf("Key: %s\n", key);

    // Get ciphertext length
    int ciphertextLength = strlen(ciphertext);

    // Check that key is long enough
    if (strlen(key) < ciphertextLength) {
        fprintf(stderr, "ERROR: Key is too short\n");
        return;
    }

    // Create plaintext buffer
    char plaintext[100000];

    // Call decryption function
    int result = decrypt(ciphertext, key,
                         plaintext, ciphertextLength);

    if (result == -1) {
        fprintf(stderr,
                "ERROR: Invalid character in ciphertext or key\n");
        return;
    }

    // Display plaintext
    printf("Plaintext: %s\n", plaintext);

    // Send plaintext back to client
    int totalSent = 0;

    while (totalSent < ciphertextLength) {

        charsRead = send(connectionSocket,
                         plaintext + totalSent,
                         ciphertextLength - totalSent,
                         0);

        if (charsRead < 0) {
            perror("ERROR sending plaintext");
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

    // Check usage and arguments
    if (argc < 2) {
        fprintf(stderr, "USAGE: %s port\n", argv[0]);
        exit(1);
    }

    // Prevent child processes from terminating unexpectedly
    // if a client disconnects while receiving data.
    signal(SIGPIPE, SIG_IGN);

    // Create listening socket
    int listenSocket = socket(AF_INET, SOCK_STREAM, 0);

    if (listenSocket < 0) {
        error("ERROR opening socket");
    }

    // Set up server address
    setupAddressStruct(&serverAddress, atoi(argv[1]));

    // Bind socket
    if (bind(listenSocket,
             (struct sockaddr *)&serverAddress,
             sizeof(serverAddress)) < 0) {
        error("ERROR on binding");
    }

    // Listen for connections
    if (listen(listenSocket, 5) < 0) {
        error("ERROR on listening");
    }

    // Accept clients
    while (1) {

        // Check for completed child processes
        while (waitpid(-1, NULL, WNOHANG) > 0) {
            activeChildren--;
        }

        // Check if we already have 5 active children
        if (activeChildren >= 5) {

            // Wait for one child to finish
            pid_t finishedChild;

            do {
                finishedChild = waitpid(-1, NULL, 0);
            } while (finishedChild < 0 && errno == EINTR);

            if (finishedChild > 0) {
                activeChildren--;
            }

            continue;
        }

        // Accept a new connection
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

        printf("SERVER: Accepted a connection\n");

        // Create child process
        pid_t spawnPid = fork();

        if (spawnPid < 0) {

            perror("ERROR on fork");
            close(connectionSocket);
            continue;

        }

        else if (spawnPid == 0) {

            // CHILD PROCESS

            // Child does not need listening socket
            close(listenSocket);

            // Process client's decryption request
            handleClient(connectionSocket);

            // Close client connection
            close(connectionSocket);

            // Flush output
            fflush(NULL);

            // Terminate child
            _exit(0);

        }

        else {

            // PARENT PROCESS

            // Parent does not need client socket
            close(connectionSocket);

            // Track active child
            activeChildren++;
        }
    }

    close(listenSocket);

    return 0;
}