var API_URL = "https://ontogenically-nonrelenting-bodhi.ngrok-free.dev/phishing/api";

/**
 * The main entry point called when the user opens an email.
 */
function buildAddOn(e) {
  var accessToken = e.messageMetadata.accessToken;
  var messageId = e.messageMetadata.messageId;
  
  // Fetch the actual email content from Gmail
  GmailApp.setCurrentMessageAccessToken(accessToken);
  var message = GmailApp.getMessageById(messageId);
  var rawContent = message.getRawContent();

  // Send to your Python Backend
  var analysis = fetchAnalysis(rawContent);
  
  // Render the Card
  return createResultCard(analysis);
}


function testAutomaticRun() {
  console.log("Attempting to find the latest email in your Inbox...");

  // Get the very last email thread from your Inbox
  var threads = GmailApp.getInboxThreads(0, 1);
  
  if (threads.length === 0) {
    console.log("Error: Your Inbox appears empty. Send yourself an email first.");
    return;
  }

  // Extract the message automatically (No copy-paste needed)
  var message = threads[0].getMessages()[0];
  var subject = message.getSubject();
  
  console.log("Success! Found email with subject: '" + subject + "'");
  console.log("Using Message ID: " + message.getId());

  // Get Content and Send to Python
  var rawContent = message.getRawContent();
  console.log("Sending to Python backend...");
  
  var analysis = fetchAnalysis(rawContent);
  
  // Print the result
  console.log("Python Result:", JSON.stringify(analysis, null, 2));
}


function fetchAnalysis(rawText) {
  var payload = {
    "raw_content": rawText
  };
  
  var options = {
    "method": "post",
    "contentType": "application/json",
    "payload": JSON.stringify(payload),
    "muteHttpExceptions": true
  };
  
  try {
    var response = UrlFetchApp.fetch(API_URL, options);
    return JSON.parse(response.getContentText());
  } catch (err) {
    return { "error": "Could not reach Python Backend. Is ngrok running?" };
  }
}

function createResultCard(data) {
  var card = CardService.newCardBuilder();
  var section = CardService.newCardSection();

  if (data.error) {
    section.addWidget(CardService.newTextParagraph().setText("<b>Error:</b> " + data.error));
    return card.addSection(section).build();
  }

  // Prepare Header Elements
  var riskTitle = data.risk_level ? data.risk_level.toUpperCase() + " RISK" : "UNKNOWN RISK";
  
  var header = CardService.newCardHeader()
    .setTitle(riskTitle)
    .setSubtitle("Confidence: " + data.confidence + "% | Score: " + data.score)
    .setImageStyle(CardService.ImageStyle.CIRCLE)
    .setImageUrl("https://www.gstatic.com/images/icons/material/system/1x/security_black_24dp.png");
    
  card.setHeader(header);

  // Prepare the Verdict Icon Object (Crucial Fix)
  var iconEnum = data.is_phishing ? CardService.Icon.WARNING : CardService.Icon.EMAIL;
  var verdictIcon = CardService.newIconImage().setIcon(iconEnum);

  // Verdict
  section.addWidget(CardService.newDecoratedText()
    .setTopLabel("Verdict")
    .setText(data.is_phishing ? "PHISHING DETECTED" : "Safe Email")
    .setStartIcon(verdictIcon) // Now passing the Object, not the Enum
    .setWrapText(true));

  // Indicators
  if (data.indicators && data.indicators.length > 0) {
    section.addWidget(CardService.newTextParagraph().setText("<b>Detected Indicators:</b>"));
    
    // Create a reusable Bookmark icon object
    var bookmarkIcon = CardService.newIconImage().setIcon(CardService.Icon.BOOKMARK);

    data.indicators.forEach(function(indicator) {
      section.addWidget(CardService.newDecoratedText()
        .setText(indicator)
        .setWrapText(true)
        .setStartIcon(bookmarkIcon)); // Fixed here too
    });
  } else {
    section.addWidget(CardService.newTextParagraph().setText("No suspicious indicators found."));
  }

  card.addSection(section);
  return card.build();
}



