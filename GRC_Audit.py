import json 
import os
import sys 
import argparse
import uuid

FILE_PATH = "vendors.json"

def initialize_storage():
    if not os.path.exists(FILE_PATH):
        with open (FILE_PATH,"w") as f:
            json.dump([],f)

def load_vendors():
    initialize_storage()
    with open(FILE_PATH, "r") as f:
        return json.load(f)

def save_vendors(data):
    with open(FILE_PATH, "w") as f:
        json.dump(data, f, indent=4)

def handle_add(args):
    vendors = load_vendors()
    
    vendor_parameter = {
        "id":str(uuid.uuid4()),
        "vendor_name": args.vendor,
        "service_type": args.service,
        "requires_network_access": args.na,
        "handles_customer_data": args.rcustomerd,
        "holds_soc2_certification": args.soc2,
        "linux_username": args.username
    }
   
    vendors.append(vendor_parameter)
    save_vendors(vendors)
     
    print(f"[+] Vendor {args.vendor} added successfully.")

def handle_evaluate(args):
    vendors = load_vendors()
    target_id = None
    
    if args.vendor_id:
        target_id = args.vendor_id
    elif args.vendor:
        matched_vendors = []
        for vendor in vendors:
            if vendor["vendor_name"] == args.vendor:
                matched_vendors.append(vendor)
            
        if len(matched_vendors) == 0:
            print(f"[-] Error: Vendor name '{args.vendor}' not found in database.")
            sys.exit(1)
        elif len(matched_vendors) == 1:
            target_id = matched_vendors[0]["id"]
            print(f"[*] Resolved alias '{args.vendor}' to UUID: {target_id}")
        else:
            print(f"[!] Collision Error: Multiple vendors found with the name '{args.vendor}'.")
            print("Please re-run the evaluation using the specific --vendor-id:")
            for v in matched_vendors:
                print(f"    -> Name: {v['vendor_name']} | Service: {v['service_type']} | ID: {v['id']}")
            sys.exit(1)
            
    target_vendor = None 
    target_username = None
    has_data_access = None 
    has_net_access = None 
    has_soc2 = None
    
    for vendor in vendors:
        if vendor["id"] == target_id:
            print('Vendor found successfully....')
            target_username = vendor["linux_username"]
            has_net_access = vendor["requires_network_access"]
            has_data_access = vendor["handles_customer_data"]
            has_soc2 = vendor["holds_soc2_certification"]
            target_vendor = vendor
            break 
    
    if target_username is None:
        print("Invalid ID: Vendor id not found")
        sys.exit(1)
   
    shadow_line = None
    
    try:
        with open(args.shadow_path, "r") as f:
            for line in f:
                if line.startswith(target_username + ":"):
                    shadow_line = line.strip()
                    break
    except FileNotFoundError:
        print(f"[-] Error: Shadow file {args.shadow_path} not found.")
        sys.exit(1)

    if not shadow_line:
        print(f"[-] Error: Username {target_username} not found in shadow file.")
        sys.exit(1)

    parsed_data = shadow_line.split(":")
    
    try:
        max_pass_age = int(parsed_data[4])
        if max_pass_age > 90:
            risk_tier = "CRITICAL"
            policy_reason = f"Technical Failure: Password age ({max_pass_age} days) exceeds 90-day maximum."
        elif (has_net_access or has_data_access) and not has_soc2:
            risk_tier = "CRITICAL"
            policy_reason = "Business Failure: High-privilege access granted without SOC2 certification."
        elif (has_net_access or has_data_access) and has_soc2:
            risk_tier = "HIGH"
            policy_reason = "Monitored Access: Vendor holds SOC2, but requires continuous access review."
        else:
            risk_tier = "LOW"
            policy_reason = "Baseline: Vendor meets all standard compliance controls."
    except (IndexError, ValueError):
        print("[!] Warning: Max password age missing or invalid. Defaulting to HIGH risk.")
        risk_tier = "HIGH"
        policy_reason = "Security Risk: Credentials never expire, creating an indefinite access window for compromised accounts."

    target_vendor["risklevel"] = risk_tier
    target_vendor["policy_reason"] = policy_reason

    print(f"[+] Evaluation Complete: {target_username} is {risk_tier}. Reason: {policy_reason}")
    save_vendors(vendors)

def handle_report(args):
    vendors = load_vendors()
    print("Booting report dashboard....")
    total_vendor = len(vendors)
    critical_count = 0
    high_count = 0 
    low_count = 0
    pending_count = 0

    for vendor in vendors:
       risk = vendor.get("risklevel", "PENDING")
       if risk == "CRITICAL":
           critical_count += 1
       if risk == "HIGH":
           high_count += 1
       if risk == "LOW":
           low_count += 1
       if risk == "PENDING":
           pending_count += 1
           
    print("                GLOBAL VENDOR RISK FLEET STATUS")
    print("="*65)
    print(f" TOTAL VENDORS MONITORED : {len(vendors)}")
    print("-" * 65)
    print(f" [CRITICAL] : {critical_count}  |  [HIGH] : {high_count}  |  [LOW] : {low_count}  |  [PENDING] : {pending_count}")
    print("="*65)
   
    print(f"{'ID':<8} | {'VENDOR NAME':<18} | {'SERVICE':<15} | {'RISK TIER':<12}")
    print("-" * 65)
   
    for vendor in vendors:
      v_id = vendor["id"]
      v_name = vendor["vendor_name"]
      v_service = vendor["service_type"]
      v_risk = vendor.get("risklevel", "PENDING")
      
      print(f"{v_id[:8]:<8} | {v_name:<18} | {v_service:<15} | {v_risk:<12}")
      
    print("="*65 + "\n")

def main():
    parser = argparse.ArgumentParser(description="GRC Vendor Risk Auditor CLI")
    
    subparsers = parser.add_subparsers(help="sub-command help info", dest="command")
    
    add_parser = subparsers.add_parser("add")
    add_parser.add_argument('--vendor', help="Vendor's name")
    add_parser.add_argument('--service', help="Service Rendered by Vendor")
    add_parser.add_argument('--na', action='store_true', help="Vendor requires network access....")
    add_parser.add_argument('--rcustomerd', action='store_true', help="Vendor handles customer's data...")
    add_parser.add_argument('--soc2', action='store_true', help="Vendor has SOC2 Cert....")
    add_parser.add_argument("--username", help="Vendor's Linux username")
   
    evaluate_parser = subparsers.add_parser("evaluate")
    
    group = evaluate_parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--vendor-id', type=str, help="Enter exact Vendor UUID")
    group.add_argument('--vendor', type=str, help="Enter Vendor Name to search")
    
    evaluate_parser.add_argument('--shadow-path', help="Provide shadow-path for auditing", required=True)
    
    report_parser = subparsers.add_parser("report")

    args = parser.parse_args()

    if args.command == "add":
        handle_add(args)
    elif args.command == "evaluate":
        handle_evaluate(args)
    elif args.command is None:
        parser.print_help()
    elif args.command == "report":
        handle_report(args)

if __name__ == "__main__":
    main()