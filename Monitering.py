import time                                                       #giving access for time related function
import re                                                         #Regular Expressions used to detect failed logs extract ips 


LOG_FILE = "auth.log"                                               # Name of the file you want to moniter 
FAILED_LOGIN_PATTERN = r"Failed password"                               # r = raw string (important for regex) You are telling python look for line that contail "failed password "#
THRESHOLD = 5                                                               # If an IP fails login 5 times → trigger alert

failed_attempts = {}                                                  # this will store the ip failed to login with number of times its like a dictionary 
                                                                        
def monitor_log():                                                                         # defines the function that will continously moniter logs                  
    with open(LOG_FILE, "r") as file:                                                            #open the file in the read mod      
        

                    file.seek(0, 2)                                                                 ##Moves cursor to end of file                                               

        while True:                                                                           #Script runs forever (like real monitoring tools)
            line = file.readline()                                                              #Reads one new line from the log

            if not line:                                                                       #if no new log wait 0.5 secon and try again 
                time.sleep(0.5)
                continue

            process_line(line)                                                                  #Sends each log line to another function for analysis


def process_line(line):                                                                            # this is where detection happens 
    global failed_attempts

    if re.search(FAILED_LOGIN_PATTERN, line):                                                    #does this line contain failed password
        ip = extract_ip(line)                                                                      # extract the ip from log file 

        if ip:                                                                                                 #ensures ip was found 
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1                                             # if IP not in dict, start at 0

            print(f"[!] Failed login from {ip} ({failed_attempts[ip]} attempts)")                                 #Prints attack info in real-time

            if failed_attempts[ip] >= THRESHOLD:                                                                  #if attempts greater than threshold 
                alert(ip)                                                                                      #calls alert function 


def extract_ip(line):                                                                                      
    match = re.search(r"\d+\.\d+\.\d+\.\d+", line)
    return match.group(0) if match else None                                                                    #if ip found return ip else return nothing 


def alert(ip):
    print(f"\n🚨 ALERT: Possible brute-force attack from {ip} 🚨\n")                                                      


if __name__ == "__main__":
    monitor_log()