import os
import sys
import pandas as pd
import time

# Standardize path so we can import the detector from anywhere
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from phishing_detector import PhishingDetector

# https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset?select=phishing_email.csv
DATASET_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '../data/nazario_enron_merged.csv'))  # Update path
OUTPUT_FN_CSV = "false_negatives.csv"

# Global Counters
TP = 0; TN = 0; FP = 0; FN = 0
FN_SAMPLES = [] 

def map_columns(df):
    """
    Dynamically maps dataset columns to our internal standard names:
    'sender', 'receiver', 'subject', 'body', 'label'
    """
    # Normalize existing columns to lowercase
    df.columns = df.columns.str.lower().str.strip()
    cols = df.columns
    
    mapping = {}
    
    # 1. Map Body (Critical)
    if 'body' in cols: mapping['body'] = 'body'
    elif 'content' in cols: mapping['body'] = 'content'
    elif 'text' in cols: mapping['body'] = 'text'
    else: raise ValueError("Dataset missing 'Body' column!")

    # 2. Map Subject
    if 'subject' in cols: mapping['subject'] = 'subject'
    else: mapping['subject'] = None # Will fill with default

    # 3. Map Sender
    if 'sender' in cols: mapping['sender'] = 'sender'
    elif 'from' in cols: mapping['sender'] = 'from'
    elif 'sender email' in cols: mapping['sender'] = 'sender email'
    else: mapping['sender'] = None

    # 4. Map Receiver
    if 'receiver' in cols: mapping['receiver'] = 'receiver'
    elif 'to' in cols: mapping['receiver'] = 'to'
    elif 'receiver email' in cols: mapping['receiver'] = 'receiver email'
    else: mapping['receiver'] = None

    # 5. Map Label
    if 'label' in cols: mapping['label'] = 'label'
    elif 'class' in cols: mapping['label'] = 'class'
    elif 'spam' in cols: mapping['label'] = 'spam' # Sometimes called 'spam' (1/0)
    else: raise ValueError("Dataset missing 'Label' column!")

    return mapping

def run_evaluation():
    if not os.path.exists(DATASET_PATH):
        print(f"Error: Dataset '{DATASET_PATH}' not found.")
        return

    print(f"Loading {DATASET_PATH}...")
    df = pd.read_csv(DATASET_PATH)
    print(f"Raw Columns: {list(df.columns)}")

    # Get dynamic mapping
    col_map = map_columns(df)
    
    print(f"Starting evaluation on {len(df)} emails...")
    start_time = time.time()

    global TP, TN, FP, FN, FN_SAMPLES

    for index, row in df.iterrows():
        # --- ADAPTER: FETCH DATA SAFELY ---
        body = str(row[col_map['body']]) if pd.notna(row[col_map['body']]) else ""
        
        subject = ""
        if col_map['subject']:
            subject = str(row[col_map['subject']]) if pd.notna(row[col_map['subject']]) else ""
            
        sender = "unknown@example.com"
        if col_map['sender']:
            sender = str(row[col_map['sender']]) if pd.notna(row[col_map['sender']]) else "unknown@example.com"
            
        receiver = "me@example.com"
        if col_map['receiver']:
            receiver = str(row[col_map['receiver']]) if pd.notna(row[col_map['receiver']]) else "me@example.com"

        # --- RECONSTRUCT RAW EMAIL ---
        # This simulates what the detector expects from an .eml file
        raw_email_simulated = (
            f"From: {sender}\n"
            f"To: {receiver}\n"
            f"Subject: {subject}\n\n"
            f"{body}"
        )

        # --- RUN DETECTOR ---
        detector = PhishingDetector(raw_email_simulated)
        result = detector.analyze()
        predicted_phish = bool(result.get('is_phishing', False))

        # --- CHECK GROUND TRUTH ---
        # Adjust logic if your dataset uses 'spam'/'ham' strings instead of 1/0
        label_val = row[col_map['label']]
        if isinstance(label_val, str):
            # Handle "spam"/"ham" text labels common in Enron
            actual_phish = (label_val.lower().strip() == 'spam' or label_val == '1')
        else:
            actual_phish = bool(label_val == 1)

        # --- UPDATE METRICS ---
        if predicted_phish and actual_phish:
            TP += 1
        elif not predicted_phish and not actual_phish:
            TN += 1
        elif predicted_phish and not actual_phish:
            FP += 1
        elif not predicted_phish and actual_phish:
            FN += 1
            # Capture False Negative for analysis
            FN_SAMPLES.append({
                "index": index,
                "sender": sender,
                "receiver": receiver,
                "subject": subject[:50], # Truncate for readability
                "body_snippet": body, # Truncate for readability
                "score": result.get("score"),
                "indicators": str(result.get("indicators"))
            })

    # Save results
    # if FN_SAMPLES:
    #     pd.DataFrame(FN_SAMPLES).to_csv(OUTPUT_FN_CSV, index=False)
    #     print(f"\nSaved {len(FN_SAMPLES)} False Negatives to {OUTPUT_FN_CSV}")

    end_time = time.time()
    print_report(len(df), end_time - start_time)


def print_report(total_emails, duration):
    print("\n" + "=" * 40)
    print("       PHISHING DETECTOR EVALUATION       ")
    print("=" * 40)

    # Avoid division by zero
    precision = TP / (TP + FP) if (TP + FP) > 0 else 0
    recall = TP / (TP + FN) if (TP + FN) > 0 else 0
    accuracy = (TP + TN) / total_emails

    print(f"\nProcessing Time: {duration:.2f} seconds ({duration / total_emails * 1000:.1f}ms per email)")
    print(f"Total Evaluated: {total_emails}")

    print("\n--- CONFUSION MATRIX ---")
    print(f"{'':<15} | {'Actual Phish':<12} | {'Actual Safe':<12}")
    print("-" * 46)
    print(f"{'Pred Phish':<15} | {TP:<12} | {FP:<12} (False Positives)")
    print(f"{'Pred Safe':<15} | {FN:<12} | {TN:<12}")

    print("\n--- KEY METRICS ---")
    print(f"Accuracy:  {accuracy:.2%}")
    print(f"Precision: {precision:.2%} (Trustworthiness)")
    print(f"Recall:    {recall:.2%} (Catch Rate)")
    print("=" * 40)

if __name__ == "__main__":
    run_evaluation()