# app.py (Encrypted File Transfer - Final Version with In-Memory Storage)

from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from cryptography.fernet import Fernet
from dotenv import load_dotenv
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os
import secrets
import io
from werkzeug.utils import secure_filename

load_dotenv()

app = Flask(__name__)
app.secret_key = secrets.token_urlsafe(16) 
app.config['SERVER_NAME'] = os.getenv('PUBLIC_SERVER_NAME') 

# Dictionary to store file metadata (in memory): 
# {token: {'key': Fernet_Key_Bytes, 'encrypted_data': Encrypted_Content_Bytes, 'sender_email': SenderEmail, 'original_filename': Filename}}
FILE_METADATA = {} 

# --- Encryption/Decryption Functions ---

def generate_fernet_key():
    return Fernet.generate_key()

def encrypt_file_data(data, key):
    f = Fernet(key)
    return f.encrypt(data)

def decrypt_file_data(encrypted_data, key):
    f = Fernet(key)
    return f.decrypt(encrypted_data)


# --- Email Functionality (Routes renamed to reflect 'file' instead of 'message') ---

def send_file_link_to_receiver(receiver_email, token):
    """Sends ONLY the download link (NO KEY) to the receiver."""
    
    sender_email = os.getenv("MAIL_USERNAME")
    password = os.getenv("MAIL_PASSWORD")
    smtp_server = os.getenv("MAIL_SERVER")
    smtp_port = int(os.getenv("MAIL_PORT"))
    
    # URL uses the new route 'file_page'
    decryption_link = url_for('file_page', token=token, _external=True)

    message = MIMEMultipart("alternative")
    message["Subject"] = "🔒 Secure File Transfer: Action Required"
    message["From"] = sender_email
    message["To"] = receiver_email

    html = f"""\
    <html>
    <body>
        <p>A secure file has been sent to you. To download it, click the link below:</p>
        <p><a href="{decryption_link}">Click here to go to the download page</a></p>
        <p>On the download page, you will be prompted to request the decryption key from the sender.</p>
    </body>
    </html>
    """
    message.attach(MIMEText(html, "html"))

    try:
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(sender_email, password)
            server.sendmail(sender_email, receiver_email, message.as_string())
        return True
    except Exception as e:
        print(f"Error sending link email: {e}")
        return False

def send_key_to_sender(sender_email, key, original_filename, token):
    """Emails the KEY to the original sender for manual relay."""
    
    service_email = os.getenv("MAIL_USERNAME")
    password = os.getenv("MAIL_PASSWORD")
    smtp_server = os.getenv("MAIL_SERVER")
    smtp_port = int(os.getenv("MAIL_PORT"))
    
    # URL uses the new route 'file_page'
    download_link = url_for('file_page', token=token, _external=True)

    message = MIMEMultipart("alternative")
    message["Subject"] = f"🔑 DECRYPTION KEY REQUESTED for {original_filename}"
    message["From"] = service_email
    message["To"] = sender_email

    html = f"""\
    <html>
    <body>
        <p>The receiver has requested the key for file: <strong>{original_filename}</strong>.</p>
        <p>Please relay the following key to the receiver securely:</p>
        <p><strong>Decryption Key:</strong> <code style="font-size: 1.2em; color: blue;">{key.decode()}</code></p>
        <p>The receiver's download link is: <a href="{download_link}">View Download Page</a></p>
        <p><strong>NOTE: This key was sent to you (the sender) to prevent simultaneous delivery with the file.</strong></p>
    </body>
    </html>
    """
    message.attach(MIMEText(html, "html"))

    try:
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(service_email, password)
            server.sendmail(service_email, sender_email, message.as_string())
        return True
    except Exception as e:
        print(f"Error sending key email: {e}")
        return False


# --- Flask Routes ---

@app.route('/')
def index():
    return render_template('index.html')

# UPDATED ROUTE: /send_file (Sender uploads file)
@app.route('/send_file', methods=['POST'])
def send_file_route():
    if 'file' not in request.files:
        flash('No file part')
        return redirect(request.url)
        
    file = request.files['file']
    receiver_email = request.form.get('receiver_email')
    sender_email = request.form.get('sender_email') 

    if file.filename == '' or not receiver_email or not sender_email:
        flash('File, receiver email, and sender email are required.')
        return redirect(url_for('index'))

    original_filename = secure_filename(file.filename)
    file_data = file.read() # Read file content into memory
    key = generate_fernet_key()
    file_token = secrets.token_urlsafe(20)
    encrypted_data = encrypt_file_data(file_data, key)
    
    # Store encrypted content (bytes) directly in the dictionary (in memory)
    FILE_METADATA[file_token] = {
        'key': key, 
        'encrypted_data': encrypted_data, # STORED IN MEMORY
        'original_filename': original_filename,
        'sender_email': sender_email 
    }
    
    if send_file_link_to_receiver(receiver_email, file_token):
        flash(f'File encrypted. Link successfully sent to {receiver_email}.')
        flash(f'A key request email will be sent to the sender ({sender_email}) when the receiver is ready.')
    else:
        flash('File encrypted, but failed to send link email. Check server logs.')
        
    return redirect(url_for('index'))

# UPDATED ROUTE: /file/<token> (Receiver download page)
@app.route('/file/<token>')
def file_page(token):
    if token not in FILE_METADATA:
        return "Invalid file link or file expired.", 404
    
    return render_template('download.html', token=token, request_sent=request.args.get('request_sent'))

# ROUTE: /request_key/<token> (Stays the same name)
@app.route('/request_key/<token>', methods=['POST'])
def request_key(token):
    """Route handles the receiver's key request and emails the key to the SENDER."""
    if token not in FILE_METADATA:
        flash("Invalid request.")
        return redirect(url_for('file_page', token=token))

    metadata = FILE_METADATA.get(token)
    key = metadata['key']
    sender_email = metadata['sender_email']
    original_filename = metadata['original_filename']

    if send_key_to_sender(sender_email, key, original_filename, token):
        flash(f"✅ Key request sent successfully to the sender ({sender_email}). Please contact them to get the key.")
    else:
        flash("❌ Failed to send key request email. Please check server logs.")
        
    # Redirect uses the updated function name 'file_page'
    return redirect(url_for('file_page', token=token, request_sent='true'))


# UPDATED ROUTE: /decrypt_and_download/<token> (Receiver submits key)
@app.route('/decrypt_and_download/<token>', methods=['POST'])
def decrypt_and_download_route(token):
    if token not in FILE_METADATA:
        return "Invalid file link or file expired.", 404
        
    entered_key_str = request.form.get('decryption_key')
    
    try:
        entered_key = entered_key_str.encode() 
    except:
        flash("Invalid key format.")
        return redirect(url_for('file_page', token=token))

    metadata = FILE_METADATA.get(token)
    expected_key = metadata['key']
    encrypted_data = metadata['encrypted_data']
    original_filename = metadata['original_filename']
    
    if entered_key != expected_key:
        flash("❌ The key you entered is incorrect. Please ask the sender to verify the key.")
        return redirect(url_for('file_page', token=token))
        
    try:
        decrypted_data = decrypt_file_data(encrypted_data, expected_key)
        
        # NOTE: You can uncomment the line below to delete the file data 
        # from memory immediately after successful download for security:
        # del FILE_METADATA[token]

        return send_file(
            io.BytesIO(decrypted_data), 
            mimetype='application/octet-stream',
            as_attachment=True,
            download_name=original_filename
        )

    except Exception as e:
        print(f"Decryption/Download error: {e}")
        flash("An error occurred during decryption.")
        return redirect(url_for('file_page', token=token))

if __name__ == '__main__':
    app.run(debug=True)