#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <gtk/gtk.h>
#include <time.h>

#define SERVER_PORT "587"
#define BUFFER_SIZE 1000
#define GMAIL_SERVER "smtp.gmail.com"

typedef struct {
    GtkWidget *window;
    GtkWidget *recipient_entry;
    GtkWidget *subject_entry;
    GtkWidget *message_view;
    GtkWidget *status_label;
    char *username;
    char *user_app_pass;
} AppWidgets;

// Read and send handlers for non-TLS commands and responses
void send_command(int sockfd, const char *command) {
    printf("Sending command: %s", command);
    write(sockfd, command, strlen(command));
}

int read_response(int sockfd) {
    char buffer[BUFFER_SIZE];

    int n = read(sockfd, buffer, BUFFER_SIZE - 1);

    if (n <= 0) {
        fprintf(stderr, "Error reading server response\n");
        exit(1);
    }

    buffer[n] = '\0';
    printf("Server response: %s\n", buffer);
    int response_code = atoi(buffer);
    return response_code;

}

// Read and send handlers for TLS commands and responses
void send_command_tls(SSL *ssl, const char *command) {
    printf("Sending command: %s", command);
    int n = SSL_write(ssl, command, strlen(command));

    if (n <= 0) {
        fprintf(stderr, "Error sending TLS command\n");
        exit(1);
    }
}

int read_response_tls(SSL *ssl) {
    char buffer[BUFFER_SIZE];

    int n = SSL_read(ssl, buffer, BUFFER_SIZE - 1);

    if (n <= 0) {
        fprintf(stderr, "Error reading TLS response\n");
        exit(1);
    }

    buffer[n] = '\0';

    printf("Server response: %s\n", buffer);

    int response_code = atoi(buffer);

    return response_code;
}

// Send EHLO command to server and read response
int ehlo_handler(int sockfd, SSL *ssl, int useSSL){
    char hostname[BUFFER_SIZE];
    char ehlo_cmd[BUFFER_SIZE + 7];

    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return 0;
    }

    hostname[sizeof(hostname) - 1] = '\0';

    snprintf(ehlo_cmd, sizeof(ehlo_cmd), "EHLO %s\r\n", hostname);
    if(useSSL){
        send_command_tls(ssl, ehlo_cmd);
        if(read_response_tls(ssl) != 250){
            return 0;
        }   
    }
    else{
        send_command(sockfd, ehlo_cmd);
            if(read_response(sockfd) != 250){
        return 0;
        }
    }

    return 1;
}

// send STARTTLS command to server and initiate TLS handshake
SSL *starttls_handler(int sockfd) {

    // Create TLS context
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    // Require valid server certificates
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Create SSL object
    SSL *ssl = SSL_new(ctx);

    if (ssl == NULL) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Set hostname for SNI and certificate verification
    SSL_set_tlsext_host_name(ssl, GMAIL_SERVER);
    SSL_set1_host(ssl, GMAIL_SERVER);

    // Associate SSL object with existing TCP socket
    SSL_set_fd(ssl, sockfd);

    // Send STARTTLS over unencrypted TCP
    const char *command = "STARTTLS\r\n";

    write(sockfd, command, strlen(command));

    printf("Sending STARTTLS\n");

    // Read server's response (expect 220)
    if (read_response(sockfd) != 220) {
        fprintf(stderr, "Server rejected STARTTLS\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Perform TLS handshake
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "TLS handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Verify certificate validation
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        fprintf(stderr, "Server certificate verification failed\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    printf("TLS connection established successfully!\n");

    return ssl;
}

// Authorization handler for SMTP AUTH PLAIN using Base64 encoding of email address and app password
int auth_handler(SSL *ssl, char *username, char *user_app_pass){
    char auth_string[BUFFER_SIZE];
    char encoded[BUFFER_SIZE];
    char auth_cmd[BUFFER_SIZE + 13];
    int len = 1 + strlen(username) + 1 + strlen(user_app_pass);

    auth_string[0] = '\0';
    strcpy(auth_string + 1, username);
    auth_string[1 + strlen(username)] = '\0';
    strcpy(auth_string + 2 + strlen(username), user_app_pass);

    // Encode auth_string in Base64
    int encoded_len = EVP_EncodeBlock((unsigned char *)encoded, (unsigned char *)auth_string, len);
    encoded[encoded_len] = '\0';

    //Send Auth Command
    snprintf(auth_cmd, sizeof(auth_cmd), "AUTH PLAIN %s\r\n", encoded);
    printf("Sending command: AUTH PLAIN \r\n");
    int n = SSL_write(ssl, auth_cmd, strlen(auth_cmd));
    if (n <= 0) {
        fprintf(stderr, "Error sending TLS command\n");
        exit(1);
    }
    if(read_response_tls(ssl) != 235){
       return 0;
    }

    return 1;
}

//Send MAIL FROM command to server 
int mail_from_handler(SSL *ssl, char *mailFrom){
    char mail_from_cmd[BUFFER_SIZE];

    snprintf(mail_from_cmd, sizeof(mail_from_cmd), "MAIL FROM: <%s>\r\n", mailFrom);
    send_command_tls(ssl, mail_from_cmd);
    if(read_response_tls(ssl) != 250){
        return 0;
    }   
    return 1;
}

//send RCPT TO command to server
int rcpt_to_handler(SSL *ssl, char *rcptTo){
    char rcpt_to_cmd[BUFFER_SIZE];

    snprintf(rcpt_to_cmd, sizeof(rcpt_to_cmd), "RCPT TO: <%s>\r\n", rcptTo);
    send_command_tls(ssl, rcpt_to_cmd);
    if(read_response_tls(ssl) != 250){
        return 0;
    }   
    return 1;
}

//Format Email body and send to server.
int data_handler(SSL *ssl, char *username, char *recipient, char *subject, char *body) {

    char email_data[10000];
    char date[100];
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);

    strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S %z", tm_info);

    snprintf(email_data, sizeof(email_data),
        "Date: %s\r\n"
        "From: %s\r\n"
        "To: %s\r\n"
        "Subject: %s\r\n"
        "\r\n"
        "%s\r\n"
        ".\r\n",
        date, username, recipient, subject, body);

    send_command_tls(ssl, "DATA\r\n");

    if (read_response_tls(ssl) != 354) {
        return 0;
    }

    send_command_tls(ssl, email_data);

    if (read_response_tls(ssl) != 250) {
        return 0;
    }

    return 1;
}

// Activates when the send button is pressed. Connects to google server, authenticates, sets sender and recipient, sends data, then cloes connection
int send_email(char *username, char *user_app_pass, char *recipient, char *subject, char *body){
    int sockfd = -1;
    struct addrinfo hints, *server_info, *p;
    int failure = 0;

    // Configure DNS lookup
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    // Resolve Gmail SMTP server
    int status = getaddrinfo(GMAIL_SERVER, SERVER_PORT, &hints, &server_info);

    if (status != 0) {
        fprintf(stderr, "DNS lookup failed: %s\n", gai_strerror(status));
        exit(1);
    }

    printf("DNS lookup successful for %s\n", GMAIL_SERVER);

    // Try each returned IP address
    for (p = server_info; p != NULL; p = p->ai_next) {

        // Create socket
        sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol
        );

        if (sockfd < 0) {
            continue;
        }

        // Connect to SMTP server
        if (connect(sockfd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }

        close(sockfd);
        sockfd = -1;
    }

    freeaddrinfo(server_info);

    // Check connection
    if (sockfd < 0) {
        fprintf(stderr, "Could not connect to Gmail SMTP server\n");
        failure = 1;
        goto cleanup;
    }

    printf("Connected to Gmail SMTP server!\n");

    // Read initial SMTP greeting
    if (read_response(sockfd) != 220) {
        fprintf(stderr, "Invalid SMTP greeting\n");
        failure = 1;
        goto cleanup;
    }

    // Send EHLO
    if(ehlo_handler(sockfd, NULL, 0) == 0){
        fprintf(stderr, "EHLO failed\n");
        failure = 1;
        goto cleanup;
    }

    // Initialialize StartTLS
    SSL *ssl = starttls_handler(sockfd);
    if (ssl == NULL) {
        failure = 1;
        goto cleanup;
    }
    SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);

    // Send EHLO Again once TLS encryption enabled
    if(ehlo_handler(sockfd, ssl, 1) == 0){
        fprintf(stderr, "EHLO failed\n");
        failure = 1;
        goto cleanup;
    }

    //Authenticate with server
    if(auth_handler(ssl, username, user_app_pass) == 0){
        fprintf(stderr, "Authentification failed\n");
        failure = 1;
        goto cleanup;
    }

    // Send Sender and Recipient  
    if(mail_from_handler(ssl, username) == 0){
        fprintf(stderr, "MAIL FROM failed\n");
        failure = 1;
        goto cleanup;
    }

    if(rcpt_to_handler(ssl, recipient) == 0){
        fprintf(stderr, "RCPT TO failed\n");
        failure = 1;
        goto cleanup;
    }

    //open data file and send to server
    if(data_handler(ssl, username, recipient, subject, body) == 0){
        fprintf(stderr, "DATA failed\n");
        failure = 1;
        goto cleanup;
    }


    // Send SMTP QUIT
    send_command_tls(ssl, "QUIT\r\n");
    int response = read_response_tls(ssl);
    if (response != 221) {
        fprintf(stderr, "Unexpected QUIT response: %d\n", response);
    }

cleanup:
    printf("Cleaning up resources...\n");

    // TLS cleanup
    if (ssl != NULL) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }

    if (ctx != NULL) {
        SSL_CTX_free(ctx);
    }

    // TCP cleanup
    if (sockfd >= 0) {
        close(sockfd);
    }
    
    printf("Cleanup complete.\n");

    if(failure){
        return 0;
    }    
    return 1;
}

// Callback function for the "Send Email" button. Collects input from the GUI and calls send_email.
void send_button_handler(GtkWidget *send_button, gpointer data){
     AppWidgets *widgets = data;

    // Get recipient
    const char *recipient = gtk_entry_get_text(GTK_ENTRY(widgets->recipient_entry));

    // Get subject
    const char *subject = gtk_entry_get_text(GTK_ENTRY(widgets->subject_entry));

    // Get message body
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(widgets->message_view));

    GtkTextIter start, end;

    gtk_text_buffer_get_bounds(buffer, &start, &end);

    char *body = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);

    // Basic validation
    if (strlen(recipient) == 0 ||
        strlen(subject) == 0 ||
        strlen(body) == 0) {
        gtk_label_set_text(GTK_LABEL(widgets->status_label), "Please fill out all fields.");
        g_free(body);
        return;
    }

    gtk_label_set_text(GTK_LABEL(widgets->status_label), "Sending email...");

    // Call SMTP implementation
    int result = send_email(widgets->username, widgets->user_app_pass, (char *) recipient, (char *) subject, body);

    if (result) {
        gtk_label_set_text(GTK_LABEL(widgets->status_label), "Email sent successfully!");
    }
    else {
        gtk_label_set_text(GTK_LABEL(widgets->status_label), "Failed to send email.");
    }

    g_free(body);
}

// GTK application activation function, sets up the GUI and connects signals
void activate(GtkApplication *app, gpointer user_data) {
    AppWidgets *widgets = user_data;

    widgets->window = gtk_application_window_new(app);

    gtk_window_set_title(GTK_WINDOW(widgets->window), "SMTP Client");

    gtk_window_set_default_size(GTK_WINDOW(widgets->window), 900, 600);

    GtkWidget *grid = gtk_grid_new();
    gtk_widget_set_hexpand(grid, TRUE);
    gtk_widget_set_vexpand(grid, TRUE);

    gtk_grid_set_row_spacing(GTK_GRID(grid), 10);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 10);

    gtk_container_set_border_width(GTK_CONTAINER(grid), 20);

    gtk_container_add(GTK_CONTAINER(widgets->window), grid);
    
    // Recipient
    GtkWidget *recipient_label = gtk_label_new("To:");

    widgets->recipient_entry = gtk_entry_new();

    gtk_entry_set_placeholder_text(GTK_ENTRY(widgets->recipient_entry), "Recipient email address");

    // Subject
    GtkWidget *subject_label = gtk_label_new("Subject:");

    widgets->subject_entry = gtk_entry_new();

    gtk_entry_set_placeholder_text(GTK_ENTRY(widgets->subject_entry), "Email subject");

    //Make both input and subject scale horizontally with window
    gtk_widget_set_hexpand(widgets->recipient_entry, TRUE);
    gtk_widget_set_hexpand(widgets->subject_entry, TRUE);

    // Message body
    GtkWidget *message_label = gtk_label_new("Message:");
    gtk_widget_set_valign(message_label, GTK_ALIGN_START);

    widgets->message_view = gtk_text_view_new();

    //make message view scale vertically and horizontally
    gtk_widget_set_hexpand(widgets->message_view, TRUE);
    gtk_widget_set_vexpand(widgets->message_view, TRUE);

    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(widgets->message_view), GTK_WRAP_WORD_CHAR);

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);

    //make scrolled window scale vertically and horizontally
    gtk_widget_set_hexpand(scroll, TRUE);
    gtk_widget_set_vexpand(scroll, TRUE);

    gtk_widget_set_size_request(scroll, -1, 300);

    gtk_container_add(GTK_CONTAINER(scroll), widgets->message_view);
    
    // Send button
    GtkWidget *send_button = gtk_button_new_with_label("Send Email");

    // status label
    widgets->status_label = gtk_label_new("Ready to send.");

    gtk_widget_set_size_request(widgets->status_label, 180, -1);

    gtk_widget_set_halign(widgets->status_label, GTK_ALIGN_START);

    // Attach widgets to grid
    gtk_grid_attach(GTK_GRID(grid), recipient_label, 0, 0, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), widgets->recipient_entry, 1, 0, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), subject_label, 0, 1, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), widgets->subject_entry, 1, 1, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), message_label, 0, 2, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), scroll, 1, 2, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), send_button, 1, 3, 1, 1);

    gtk_grid_attach(GTK_GRID(grid), widgets->status_label, 0, 4, 1, 1);

    // Connect button callback
    g_signal_connect(send_button, "clicked", G_CALLBACK(send_button_handler), widgets);

    gtk_widget_show_all(widgets->window);
}


int main(int argc, char *argv[]) {

    if (argc != 3) {
        fprintf(stderr, "Usage: %s <Username> <App Password>\n", argv[0]);
        return 1;
    }

    AppWidgets widgets = {0};

    widgets.username = argv[1];
    widgets.user_app_pass = argv[2];

    GtkApplication *app =gtk_application_new("com.example.smtpclient",G_APPLICATION_DEFAULT_FLAGS);

    g_signal_connect(app, "activate", G_CALLBACK(activate), &widgets);

    int status = g_application_run(G_APPLICATION(app), 0, NULL);

    g_object_unref(app);

    return status;
}









 