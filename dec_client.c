
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>

// Error function used for reporting issues
void error(const char *msg) {
    perror(msg);
    exit(1);
}

// Set up the address struct
void setupAddressStruct(struct sockaddr_in* address,
                        int portNumber,
                        char* hostname) {

    memset((char*) address, '\0', sizeof(*address));
    
    // use IPv4 address
    address->sin_family = AF_INET;
    address->sin_port = htons(portNumber);

    struct hostent* hostInfo = gethostbyname(hostname);
                            
    if (hostInfo == NULL) {
        fprintf(stderr, "CLIENT: ERROR, no such host\n");
        exit(1);
    }

    memcpy((char*) &address->sin_addr.s_addr,
           hostInfo->h_addr_list[0],
           hostInfo->h_length);
}

// READ FILE
char *readFile(char *filename) {
    FILE *file = fopen(filename, "r");

    if (file == NULL) {
        fprintf(stderr, "ERROR: Cannot open %s\n", filename);
        exit(1);
    }

    char *contents = malloc(100000);

    if (contents == NULL) {
        fprintf(stderr, "ERROR: Memory allocation failed\n");
        fclose(file);
        exit(1);
    }

    size_t bytesRead = fread(contents, 1, 99999, file);
    contents[bytesRead] = '\0';

    // Remove trailing newline
    contents[strcspn(contents, "\n")] = '\0';

    fclose(file);
    return contents;
}

int main(int argc, char *argv[]) {
    int socketFD, charsWritten, charsRead;
    struct sockaddr_in serverAddress;
    char buffer[256];

    // Check usage & args
    if (argc != 4) {
        fprintf(stderr, "USAGE: %s ciphertext key port\n", argv[0]);
        exit(1);
    }

    // Read ciphertext and key files
    char *ciphertext = readFile(argv[1]);
    char *key = readFile(argv[2]);

    // Check key length
    if (strlen(key) < strlen(ciphertext)) {
        fprintf(stderr, "ERROR: Key is too short\n");
        free(ciphertext);
        free(key);
        exit(1);
    }

    // Create a socket
    socketFD = socket(AF_INET, SOCK_STREAM, 0);

    if (socketFD < 0) {
        error("CLIENT: ERROR opening socket");
    }

    // Set up the server address struct
    setupAddressStruct(&serverAddress, atoi(argv[3]), "localhost");

    // Connect to server
    if (connect(socketFD, (struct sockaddr*)&serverAddress,
                sizeof(serverAddress)) < 0) {
        error("CLIENT: ERROR connecting");
    }

    
    // Send ciphertext and key to server
    size_t ciphertextLength = strlen(ciphertext);
    size_t keyLength = strlen(key);
    
    // Allocate memory for the message to be sent, including newline and null terminator '\0'
    char *message = malloc(ciphertextLength + keyLength + 3);

    if (message == NULL) {
        fprintf(stderr, "ERROR: Memory allocation failed\n");
        free(ciphertext);
        free(key);
        close(socketFD);
        exit(1);
    }

    // Combine ciphertext and key, separated by newlines
    sprintf(message, "%s\n%s\n", ciphertext, key);

    size_t messageLength = strlen(message);
    size_t totalSent = 0;

    // Send all data, even if send() writes only part of it
    while (totalSent < messageLength) {
        charsWritten = send(socketFD,
                            message + totalSent,
                            messageLength - totalSent,
                            0);

        if (charsWritten < 0) {
            free(message);
            free(ciphertext);
            free(key);
            close(socketFD);
            error("CLIENT: ERROR writing to socket");
        }

        if (charsWritten == 0) {
            fprintf(stderr, "CLIENT: ERROR, socket closed while sending\n");
            free(message);
            free(ciphertext);
            free(key);
            close(socketFD);
            exit(1);
        }

        totalSent += charsWritten;
    }

    // Free message after sending
    free(message);

    // Tell server we are done sending
    shutdown(socketFD, SHUT_WR);

    // Get return message from server
    
    // Get return message from server
    memset(buffer, '\0', sizeof(buffer));

    int receivedData = 0;

    // Write to stdout until no more data is received
    while ((charsRead = recv(socketFD, buffer, sizeof(buffer), 0)) > 0) {
        fwrite(buffer, 1, charsRead, stdout);
        receivedData = 1;
        memset(buffer, '\0', sizeof(buffer));
    }

    if (charsRead < 0) {
        error("CLIENT: ERROR reading from socket");
    }

    // Print trailing newline after ciphertext
    if (receivedData) {
        printf("\n");
    }

    // Free memory
    free(ciphertext);
    free(key);

    // Close the socket
    close(socketFD);

    return 0;
}
