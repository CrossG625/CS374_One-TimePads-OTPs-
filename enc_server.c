#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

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

int main(int argc, char *argv[]){
  int connectionSocket, charsRead;
  char buffer[256];
  struct sockaddr_in serverAddress, clientAddress;
  socklen_t sizeOfClientInfo = sizeof(clientAddress);

  // Check usage & args
  if (argc < 2) { 
    fprintf(stderr,"USAGE: %s port\n", argv[0]); 
    exit(1);
  } 
  
  // Create the socket that will listen for connections
  int listenSocket = socket(AF_INET, SOCK_STREAM, 0);
  if (listenSocket < 0) {
    error("ERROR opening socket");
  }

  // Set up the address struct for the server socket
  setupAddressStruct(&serverAddress, atoi(argv[1]));

  // Associate the socket to the port
  if (bind(listenSocket, 
          (struct sockaddr *)&serverAddress, 
          sizeof(serverAddress)) < 0){
    error("ERROR on binding");
  }

  // Start listening for connetions. Allow up to 5 connections to queue up
  listen(listenSocket, 5); 
  
  // Accept a connection, blocking if one is not available until one connects
  while(1){
    // Accept the connection request which creates a connection socket
    connectionSocket = accept(listenSocket, 
                (struct sockaddr *)&clientAddress, 
                &sizeOfClientInfo); 
    if (connectionSocket < 0){
      error("ERROR on accept");
    }

    printf("SERVER: Connected to client running at host %d port %d\n", 
                          ntohs(clientAddress.sin_addr.s_addr),
                          ntohs(clientAddress.sin_port));

    char plaintext[100000];
    char key[100000];

    // Receive plaintext
    memset(plaintext, '\0', sizeof(plaintext));

    charsRead = recv(connectionSocket, plaintext,
                    sizeof(plaintext) - 1, 0);

    if (charsRead <= 0) {
        close(connectionSocket);
        continue;
    }

    plaintext[charsRead] = '\0';

    // Remove newline
    plaintext[strcspn(plaintext, "\n")] = '\0';

    // Receive key
    memset(key, '\0', sizeof(key));

    charsRead = recv(connectionSocket, key,
                    sizeof(key) - 1, 0);

    if (charsRead <= 0) {
        close(connectionSocket);
        continue;
    }

    key[charsRead] = '\0';

    // Remove newline
    key[strcspn(key, "\n")] = '\0';

    // Display received information
    printf("Plaintext: %s\n", plaintext);
    printf("Key: %s\n", key);

    // Get plaintext length
    int plaintextLength = strlen(plaintext);

    // Check that key is long enough
    if (strlen(key) < plaintextLength) {
        fprintf(stderr, "ERROR: Key is too short\n");
        close(connectionSocket);
        continue;
    }

    // Create ciphertext buffer
    char ciphertext[100000];

    // Call encryption function
    int result = encrypt(plaintext, key, ciphertext, plaintextLength);

    if (result == -1) {
        fprintf(stderr, "ERROR: Invalid character in plaintext or key\n");
        close(connectionSocket);
        continue;
    }

    // Display ciphertext
    printf("Ciphertext: %s\n", ciphertext);
    
    // Send ciphertext back to client
    charsRead = send(connectionSocket,
                    ciphertext,
                    plaintextLength,
                    0);

    if (charsRead < 0) {
        error("ERROR sending ciphertext");
    } 

    // Close the connection socket for this client
    close(connectionSocket); 
  }
  // Close the listening socket
  close(listenSocket); 
  return 0;
}
