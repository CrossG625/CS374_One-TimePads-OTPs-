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

   
    char ciphertext[100000];
    char key[100000];
    char message[200000];

    // Receive all data from client
    memset(message, '\0', sizeof(message));

    size_t totalReceived = 0;

    while (totalReceived < sizeof(message) - 1) {
        charsRead = recv(connectionSocket,
                         message + totalReceived,
                         sizeof(message) - 1 - totalReceived,
                         0);

        if (charsRead < 0) {
            error("ERROR receiving message");
        }

        if (charsRead == 0) {
            break;
        }

        totalReceived += charsRead;
    }

    message[totalReceived] = '\0';

    // Separate plaintext and key
    char *separator = strchr(message, '\n');

    if (separator == NULL) {
        fprintf(stderr, "ERROR: Invalid message format\n");
        close(connectionSocket);
        continue;
    }

    *separator = '\0';

    strncpy(ciphertext, message, sizeof(ciphertext) - 1);
    ciphertext[sizeof(ciphertext) - 1] = '\0';

    char *keyStart = separator + 1;

    keyStart[strcspn(keyStart, "\n")] = '\0';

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
        close(connectionSocket);
        continue;
    }

    // Create plaintext buffer
    char plaintext[100000];

    // Call decryption function
    int result = decrypt(ciphertext, key, plaintext, ciphertextLength);

    if (result == -1) {
        fprintf(stderr, "ERROR: Invalid character in ciphertext or key\n");
        close(connectionSocket);
        continue;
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
            error("ERROR sending plaintext");
        }

        if (charsRead == 0) {
            break;
        }

        totalSent += charsRead;
    }

    // Close the connection socket for this client
    close(connectionSocket);
  }

  // Close the listening socket
  close(listenSocket);

  return 0;
}
