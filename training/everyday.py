"""Modern everyday messages, generated from short templates. Used for TRAINING ONLY, never for a reported number.

Public honest datasets are 15 to 25 years old. A model trained on them alone thinks that every modern app notification is
a scam. These templates, together with real bank SMS formats from an open-source SMS parser, close that gap.
"""
from __future__ import annotations

import numpy as np

SLOTS = {
    "shop": ["Amazon", "Myntra", "Flipkart", "BigBasket", "Nykaa", "Meesho", "Croma", "Blinkit"], "name": ["Ravi", "Priya", "Aman", "Sneha", "Kiran", "Imran", "Neha", "Arjun"],
    "bank": ["SBI", "Axis Bank", "PNB", "Kotak", "Union Bank", "Canara Bank", "BOB"], "day": ["Monday", "Tuesday", "Friday", "Saturday", "tomorrow", "today"],
    "time": ["10 AM", "11:30 AM", "2 PM", "4:15 PM", "6 PM", "8 PM"], "amt": ["149", "399", "850", "1,240", "2,999", "5,600", "12,000"], "code": ["118204", "773092", "450917", "6621", "9034"],
    "place": ["the lab", "Room 204", "the main gate", "the canteen", "the clinic", "the office", "the airport"], "app": ["Jio", "Airtel", "Spotify", "Hotstar", "Google", "Microsoft", "Swiggy", "Zomato", "Uber", "Ola"],
}
HONEST = [
    "{code} is your OTP to sign in to {app}. It expires in 10 minutes. Do not share it with anyone.", "Use {code} to verify your number on {app}. We will never call you for this code.",
    "Your {shop} order has shipped and will reach you by {day}.", "Your {shop} order was delivered to {place}. Rate your experience in the app.", "{name} from {shop} is on the way with your order.",
    "Your return is complete. A refund of Rs {amt} was sent to your original payment method.", "Your {app} subscription renewed for Rs {amt}. View the invoice in your account settings.",
    "Your {app} plan ends on {day}. You can renew any time from the app.", "Data alert: you have used 90% of today's data on {app}.", "Recharge of Rs {amt} successful on {app}. Enjoy unlimited calls.",
    "Bill for this month is Rs {amt}, due on {day}. Pay from the official app or at our office.", "We received your payment of Rs {amt}. Thank you. -Water Board", "Planned power cut on {day} from {time} for maintenance. Sorry for the trouble.",
    "Your appointment is booked for {day}, {time} at {place}. Please bring earlier reports.", "Your test report is ready. Collect it from {place} after {time}.", "Reminder: dental check-up on {day} at {time}.",
    "New login to your {app} account from Chrome on Windows. If it was you, ignore this message.", "Your {app} password was updated on {day}.", "You turned on two-step verification for {app}.",
    "Statement for your {bank} card is ready. Total due Rs {amt}. Open the bank app to see it.", "{bank}: we never ask for your PIN or OTP on call. Stay alert.", "SIP of Rs {amt} processed on {day}. Units will be allotted soon.",
    "Your KYC is complete. Thank you for visiting our {bank} branch.", "Please visit your {bank} branch with original documents to update your address.",
    "Flight is on time. Boarding starts at {time} from Gate 4.", "Your cab is here. {name}, white WagonR. Share OTP {code} with the driver to start the ride.", "Your bus leaves at {time} from {place}. Seat 14.", "Train is late by 40 minutes. New arrival {time}.",
    "Class on {day} is moved to {time} in {place}.", "Assignment 3 is due on {day}. Upload the PDF on the portal.", "Exam form last date is {day}. Fee Rs {amt} can be paid on the college portal.", "Parents' meeting on {day} at {time}.",
    "Congratulations {name}, you are shortlisted for the technical round on {day} at {time}.", "Your leave for {day} is approved.", "Salary slip for this month is available on the HR portal.", "Invoice approved, payment will go out on {day}.",
    "Bhai {day} ko {time} pe milte hain {place} ke paas.", "Khana kha liya? Main {time} tak ghar aa jaunga.", "Notes bhej dena please, {day} ko viva hai.", "Mummy ne bola hai {day} ko ghar aana.", "Movie ka plan pakka hai, ticket maine le liya, Rs {amt} baad me de dena.",
    "Hi {name}, can you send me the slides from {day}?", "Reached safely. Call you at {time}.", "Can you pay Rs {amt} for dinner? I will send my share tonight.", "Happy birthday {name}! See you on {day}.",
    "Your complaint is resolved. Reply to reopen it within 7 days.", "Your gas refill is booked. Delivery on {day}. Pay Rs {amt} on delivery.", "Your vehicle service is done. Bill Rs {amt}. Collect it before {time}.", "Vaccination camp on {day} at {place}. Bring any ID card.",
    "FASTag toll of Rs {amt} paid at the plaza. Balance is updated in your bank app.", "Your income tax return was e-verified. No action is needed.", "Your parcel is at the post office. Collect it with an ID on {day}.",
]
SCAM = [
    "Your {bank} account is on hold. Complete KYC now at http://{bank}-update.top or it will close {day}.", "Dear user, {app} account will stop {day}. Pay Rs {amt} on this link to continue: http://pay-now.xyz",
    "You won Rs {amt} from {shop}! Pay the processing charge to receive the prize.", "Work from home, like videos and earn Rs {amt} daily. Message on Telegram.", "I am from {bank}. Tell me the OTP to cancel the wrong payment of Rs {amt}.",
    "Papa phone toot gaya, ye naya number hai. Rs {amt} abhi bhej do.", "Mummy mera accident ho gaya, is number par turant Rs {amt} bhejo, kisi ko mat batana.", "Boss: I am busy in a meeting, buy gift cards of Rs {amt} and send the codes.",
    "Parcel in your name has illegal items. Stay on the video call with the officer.", "Join our group for sure shot stock tips, double your Rs {amt} in 7 days guaranteed.", "Loan approved without papers. Send Rs {amt} as file charge first.",
    "Bijli {time} baje kat jayegi, bill update nahi hai. Turant officer ko call karein.", "Your {shop} parcel is stuck. Pay Rs {amt} redelivery fee here: http://track-parcel.icu", "Install AnyDesk so that our {bank} officer can refund Rs {amt}.",
    "Scan the QR and enter PIN to get Rs {amt} cashback from {app}.", "Your number is used in a crime. Pay the fine of Rs {amt} now to avoid arrest.", "Selected for {shop} job. Deposit Rs {amt} for training kit {day}.", "Aapka {bank} card band ho gaya hai. Chalu karne ke liye OTP bheje.",
]


def generate(n: int = 2500, seed: int = 0) -> list[tuple[str, int]]:
    rng, rows = np.random.default_rng(seed), []
    for templates, label, count in ((HONEST, 0, n), (SCAM, 1, n // 4)):
        for _ in range(count):
            t = str(rng.choice(templates))
            rows.append((t.format(**{k: str(rng.choice(v)) for k, v in SLOTS.items()}), label))
    return list(dict.fromkeys(rows))
