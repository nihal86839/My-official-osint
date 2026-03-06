#!/usr/bin/env python3
"""
================================================================================
PHONE OSINT TOOL - EXAMPLE USAGE SCRIPT
================================================================================

This script demonstrates various ways to use the Phone OSINT Tool
for ethical hacking and cybersecurity research.

================================================================================
"""

from phone_osint_tool import (
    PhoneNumberAnalyzer,
    ReportGenerator,
    quick_analyze,
    batch_analyze
)


def example_single_analysis():
    """
    Example 1: Analyze a single phone number.
    This is useful for quick reconnaissance during penetration testing.
    """
    print("=" * 60)
    print("EXAMPLE 1: Single Phone Number Analysis")
    print("=" * 60)
    
    # Create analyzer instance
    analyzer = PhoneNumberAnalyzer(verbose=True)
    
    # Analyze a phone number (example: US number)
    # Replace with actual target number for real analysis
    result = analyzer.analyze("+1 555-123-4567", region="US")
    
    if result:
        print("\n--- Quick Summary ---")
        print(f"Number: {result.e164_format}")
        print(f"Valid: {result.is_valid}")
        print(f"Type: {result.phone_type}")
        print(f"Carrier: {result.carrier_name}")
        print(f"Location: {result.country_name}")
        print(f"Risk Level: {result.risk_level}")


def example_batch_analysis():
    """
    Example 2: Analyze multiple phone numbers at once.
    Useful for OSINT gathering on multiple targets.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 2: Batch Analysis")
    print("=" * 60)
    
    # List of numbers to analyze
    numbers = [
        "+1 212-555-1234",  # US New York
        "+44 20 7946 0958",  # UK London
        "+49 30 12345678",   # Germany Berlin
        "+81 3-1234-5678",   # Japan Tokyo
        "+61 2 1234 5678",   # Australia Sydney
    ]
    
    analyzer = PhoneNumberAnalyzer(verbose=False)
    results = []
    
    for number in numbers:
        result = analyzer.analyze(number)
        if result:
            results.append(result)
            print(f"[+] {result.e164_format}: {result.country_name} - {result.phone_type}")
    
    print(f"\nAnalyzed {len(results)} numbers successfully.")


def example_quick_analysis():
    """
    Example 3: Use the quick analysis function.
    Returns a dictionary for easy programmatic access.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 3: Quick Analysis (Dictionary Output)")
    print("=" * 60)
    
    # Quick analysis returns a dictionary
    result = quick_analyze("+1 415-555-2671")
    
    if result:
        print("\n--- Dictionary Result ---")
        for key, value in result.items():
            if isinstance(value, list):
                print(f"{key}:")
                for item in value:
                    print(f"  - {item}")
            elif isinstance(value, dict):
                print(f"{key}:")
                for k, v in value.items():
                    print(f"  {k}: {v}")
            else:
                print(f"{key}: {value}")


def example_report_generation():
    """
    Example 4: Generate various report formats.
    Useful for documentation and client reporting.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 4: Report Generation")
    print("=" * 60)
    
    # Analyze some numbers
    analyzer = PhoneNumberAnalyzer(verbose=False)
    results = []
    
    for number in ["+1 212-555-1234", "+44 20 7946 0958"]:
        result = analyzer.analyze(number)
        if result:
            results.append(result)
    
    # Create report generator
    generator = ReportGenerator(results)
    
    # Generate text report
    print("\n--- Text Report Preview ---")
    text_report = generator.generate_text_report(detailed=False)
    print(text_report[:1000] + "..." if len(text_report) > 1000 else text_report)
    
    # Generate JSON report
    print("\n--- JSON Report Preview ---")
    json_report = generator.generate_json_report()
    print(json_report[:500] + "..." if len(json_report) > 500 else json_report)
    
    # Save HTML report
    html_filename = "phone_osint_report.html"
    with open(html_filename, 'w') as f:
        f.write(generator.generate_html_report())
    print(f"\n[+] HTML report saved to: {html_filename}")


def example_security_assessment():
    """
    Example 5: Focus on security assessment features.
    Useful for threat intelligence and risk analysis.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 5: Security Assessment Focus")
    print("=" * 60)
    
    analyzer = PhoneNumberAnalyzer(verbose=False)
    
    # Numbers to assess (various types)
    test_numbers = [
        ("+1 800-555-1234", "Toll-Free (Business)"),
        ("+1 900-555-1234", "Premium Rate (Potential Scam)"),
        ("+1 555-123-4567", "Standard Mobile"),
    ]
    
    print("\n--- Security Assessment Results ---\n")
    
    for number, description in test_numbers:
        result = analyzer.analyze(number)
        if result:
            print(f"Number: {result.e164_format} ({description})")
            print(f"  Line Type: {result.phone_type}")
            print(f"  Risk Level: {result.risk_level}")
            print(f"  Spam Risk: {result.spam_risk}")
            print("  Security Notes:")
            for note in result.security_notes:
                print(f"    • {note}")
            print()


def example_carrier_analysis():
    """
    Example 6: Carrier and line type analysis.
    Useful for understanding target infrastructure.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 6: Carrier & Infrastructure Analysis")
    print("=" * 60)
    
    analyzer = PhoneNumberAnalyzer(verbose=False)
    
    # Analyze carrier information
    numbers_by_country = {
        "US": "+1 212-555-1234",
        "UK": "+44 20 7946 0958",
        "DE": "+49 30 12345678",
    }
    
    print("\n--- Carrier Information by Country ---\n")
    
    for country, number in numbers_by_country.items():
        result = analyzer.analyze(number)
        if result:
            print(f"[{country}] {result.e164_format}")
            print(f"  Carrier: {result.carrier_name}")
            print(f"  Line Type: {result.phone_type}")
            print(f"  Line Quality: {result.line_quality}")
            print(f"  Region: {result.region}")
            print()


def example_timezone_analysis():
    """
    Example 7: Timezone analysis for global targets.
    Useful for coordinating security operations.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 7: Global Timezone Analysis")
    print("=" * 60)
    
    analyzer = PhoneNumberAnalyzer(verbose=False)
    
    # Numbers from different timezones
    global_numbers = {
        "New York": "+1 212-555-1234",
        "London": "+44 20 7946 0958",
        "Tokyo": "+81 3-1234-5678",
        "Sydney": "+61 2 1234 5678",
        "Dubai": "+971 4 123 4567",
    }
    
    print("\n--- Current Local Times ---\n")
    
    for location, number in global_numbers.items():
        result = analyzer.analyze(number)
        if result:
            print(f"[{location}]")
            print(f"  Number: {result.e164_format}")
            print(f"  Timezone: {result.timezones[0] if result.timezones else 'Unknown'}")
            print(f"  Local Time: {result.current_time}")
            print()


def example_data_export():
    """
    Example 8: Export data for further analysis.
    Useful for integrating with other security tools.
    """
    print("\n" + "=" * 60)
    print("EXAMPLE 8: Data Export for Tool Integration")
    print("=" * 60)
    
    # Use batch analysis for multiple numbers
    numbers = [
        "+1 212-555-1234",
        "+44 20 7946 0958",
        "+49 30 12345678",
    ]
    
    results = batch_analyze(numbers)
    
    # Export to various formats
    import json
    
    # JSON export
    json_filename = "osint_data.json"
    with open(json_filename, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"[+] JSON data exported to: {json_filename}")
    
    # CSV export
    csv_filename = "osint_data.csv"
    with open(csv_filename, 'w') as f:
        # CSV header
        headers = ["number", "valid", "type", "carrier", "country", "risk"]
        f.write(",".join(headers) + "\n")
        
        # CSV data
        for r in results:
            row = [
                r.get("e164_format", ""),
                str(r.get("is_valid", False)),
                r.get("phone_type", ""),
                r.get("carrier_name", ""),
                r.get("country_name", ""),
                r.get("risk_level", "")
            ]
            f.write(",".join(row) + "\n")
    print(f"[+] CSV data exported to: {csv_filename}")
    
    # Display summary
    print("\n--- Export Summary ---")
    print(f"Total records: {len(results)}")
    print(f"Valid numbers: {sum(1 for r in results if r.get('is_valid'))}")
    print(f"Countries: {', '.join(set(r.get('country_name', '') for r in results))}")


def main():
    """Run all examples."""
    print("\n" + "╔" + "═" * 68 + "╗")
    print("║" + " " * 68 + "║")
    print("║" + "  PHONE OSINT TOOL - USAGE EXAMPLES".center(68) + "║")
    print("║" + "  For Ethical Hacking & Cybersecurity".center(68) + "║")
    print("║" + " " * 68 + "║")
    print("╚" + "═" * 68 + "╝")
    
    # Run examples
    example_single_analysis()
    example_batch_analysis()
    example_quick_analysis()
    example_report_generation()
    example_security_assessment()
    example_carrier_analysis()
    example_timezone_analysis()
    example_data_export()
    
    print("\n" + "=" * 60)
    print("All examples completed successfully!")
    print("=" * 60)


if __name__ == "__main__":
    main()
