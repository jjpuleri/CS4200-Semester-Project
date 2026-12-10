//this is a small list of very common passwords. Would be larger in real application. This is just a sample for my project.
const commonPasswords = ["password", "123456", "123456789", "qwerty", "abc123", "password123", "123"];
const input = document.getElementById("password");
const bar = document.getElementById("bar");
const label = document.getElementById("strength-label");
const toggle = document.getElementById("toggle");
const breachResult = document.getElementById("breach-result");

//used to wait until the user stops typing
let breachTimer = null;

//show or hide the users password
toggle.addEventListener("change", function() { input.type = toggle.checked ? "text" : "password"; });

//mark one checklist item as passed or failed
function markChecklistItem(id, passed) { document.getElementById(id).classList.toggle("pass", passed);}

//Update the strength bar and label
function showStrength(text, color, percent) {
    bar.style.width = percent + "%";
    bar.style.background = color;
    label.textContent = "Strength: " + text;
}

//asks Have I Been Pwned how many times this password appears in known data breaches.
//returns a number (0 means not found). I have detailed the process in the comments below.
async function countBreaches(pw) {
   
    const bytes = new TextEncoder().encode(pw);
    const hashBuffer = await crypto.subtle.digest("SHA-1", bytes);
    const hash = Array.from(new Uint8Array(hashBuffer))
        .map(function(b) { return b.toString(16).padStart(2, "0"); })
        .join("")
        .toUpperCase();

    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    const response = await fetch("https://api.pwnedpasswords.com/range/" + prefix);
    if (!response.ok) { throw new Error("Request failed"); }
    const text = await response.text();

    const lines = text.split("\n");
    for (const line of lines) {
        const parts = line.trim().split(":");
        if (parts[0] === suffix) { return Number(parts[1]); }
    }
    return 0;
}

//runs the breach check, then shows the result
async function runBreachCheck(pw) {
    breachResult.style.color = "black";
    breachResult.textContent = "Checking known data breaches...";
    try {
        const count = await countBreaches(pw);

        //if the user kept typing while the program waits, ignore the old result
        if (input.value !== pw) { return; }

        if (count > 0) {
            breachResult.style.color = "red";
            breachResult.textContent = "This password was found in " + count.toLocaleString() +
                " known data breaches. Please avoid using it.";
            //a leaked password is not strong, no matter how many rules it passes
            showStrength("Very Weak (found in a breach)", "red", 20);
        } else {
            breachResult.style.color = "green";
            breachResult.textContent = "Not found in any known data breaches.";
        }
    } catch (error) {
        if (input.value !== pw) { return; }
        breachResult.style.color = "gray";
        breachResult.textContent = "Could not check data breaches right now.";
    }
}

//runs the password strength check every time the user types
input.addEventListener("input", function() {
    const pw = input.value;

    //each rule is true or false
    const rules = {
        length: pw.length >= 12,
        lowercase: /[a-z]/.test(pw),
        uppercase: /[A-Z]/.test(pw),
        number: /[0-9]/.test(pw),
        special: /[!@#$%^&*]/.test(pw),
        common: pw.length > 0 && !commonPasswords.includes(pw.toLowerCase())
    };

    //update the checklist items
    markChecklistItem("rule-length", rules.length);
    markChecklistItem("rule-lowercase", rules.lowercase);
    markChecklistItem("rule-uppercase", rules.uppercase);
    markChecklistItem("rule-number", rules.number);
    markChecklistItem("rule-special", rules.special);
    markChecklistItem("rule-common", rules.common);

    //count the number of rules passed (0 to 6)
    let score = Object.values(rules).filter(Boolean).length;

    //pick a label and color based on the score
    let text = "(please enter a password)", color = "#ccc", percent = 0;
    if (pw.length > 0) {
        if (score <= 2)      {text = "Very Weak"; color = "red"; percent = 20;}
        else if (score === 3) {text = "Weak"; color = "orange"; percent = 40;}
        else if (score === 4) {text = "Moderate"; color = "yellow"; percent = 60;}
        else if (score === 5) {text = "Strong"; color = "lightgreen"; percent = 80;}
        else                  {text = "Very Strong"; color = "green"; percent = 100;}

        //a very common password is always 'Very Weak,' even if it meets all other rules
        if (!rules.common) {text = "Very Weak"; color = "red"; percent = 20;}
    }
    showStrength(text, color, percent);

    //breach check: wait until the user pauses typing (0.6 seconds) so the program don't send a request for every single keystroke
    clearTimeout(breachTimer);
    breachResult.textContent = "";
    if (pw.length > 0) {
        breachTimer = setTimeout(function() { runBreachCheck(pw); }, 600);
    }
});