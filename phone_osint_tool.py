#!/usr/bin/env python3
"""
================================================================================
PHONE NUMBER OSINT (Open Source Intelligence) GATHERING TOOL
================================================================================

AUTHOR: Cybersecurity Research Tool
VERSION: 2.0.0
PURPOSE: Educational & Ethical Hacking / Penetration Testing

================================================================================
DISCLAIMER - READ CAREFULLY BEFORE USE
================================================================================

This tool is designed EXCLUSIVELY for:
- Authorized penetration testing
- Security research and education
- Personal number verification
- Law enforcement investigations with proper authorization

ILLEGAL USE STRICTLY PROHIBITED:
- Do NOT use for stalking, harassment, or privacy invasion
- Do NOT use without proper authorization from the number owner
- Do NOT use for any malicious purposes

The author assumes NO liability for misuse of this tool.
Users are responsible for complying with all applicable laws.

================================================================================
"""

import re
import json
import socket
import time
import sys
import os
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from enum import Enum
import urllib.request
import urllib.error

# Try to import optional libraries with fallbacks
try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    from phonenumbers.phonenumberutil import (
        NumberParseException,
        PhoneNumberType,
        PhoneNumberFormat
    )
    PHONENUMBERS_AVAILABLE = True
except ImportError:
    PHONENUMBERS_AVAILABLE = False
    print("[!] Warning: 'phonenumbers' library not installed.")
    print("[!] Install with: pip install phonenumbers")

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    print("[!] Warning: 'requests' library not installed.")
    print("[!] Install with: pip install requests")


# =============================================================================
# DATA STRUCTURES
# =============================================================================

class PhoneType(Enum):
    """Enumeration of phone number types."""
    FIXED_LINE = "Fixed Line"
    MOBILE = "Mobile"
    FIXED_LINE_OR_MOBILE = "Fixed Line or Mobile"
    TOLL_FREE = "Toll Free"
    PREMIUM_RATE = "Premium Rate"
    SHARED_COST = "Shared Cost"
    VOIP = "VoIP"
    PERSONAL_NUMBER = "Personal Number"
    PAGER = "Pager"
    UAN = "Universal Access Number"
    VOICEMAIL = "Voicemail"
    UNKNOWN = "Unknown"


class RiskLevel(Enum):
    """Risk assessment levels."""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


@dataclass
class PhoneAnalysisResult:
    """Comprehensive phone number analysis result."""
    # Basic Information
    input_number: str
    formatted_number: str
    e164_format: str
    international_format: str
    national_format: str
    
    # Validation
    is_valid: bool
    is_possible: bool
    
    # Type Information
    phone_type: str
    phone_type_confidence: float
    
    # Location Information
    country_code: str
    country_name: str
    region: str
    carrier_name: str
    
    # Timezone
    timezones: List[str]
    current_time: str
    
    # Security Assessment
    risk_level: str
    security_notes: List[str]
    
    # Additional Intelligence
    line_quality: str
    spam_risk: str
    social_media_presence: Dict[str, bool]
    
    # Metadata
    analysis_timestamp: str
    data_sources: List[str]


# =============================================================================
# PHONE NUMBER ANALYSIS ENGINE
# =============================================================================

class PhoneNumberAnalyzer:
    """
    Core phone number analysis engine for OSINT gathering.
    Provides comprehensive analysis including validation, carrier lookup,
    geographic information, and security assessment.
    """
    
    # Country code to country name mapping
    COUNTRY_CODES = {
        "US": "United States", "CA": "Canada", "GB": "United Kingdom",
        "DE": "Germany", "FR": "France", "IT": "Italy", "ES": "Spain",
        "AU": "Australia", "JP": "Japan", "CN": "China", "IN": "India",
        "BR": "Brazil", "RU": "Russia", "MX": "Mexico", "KR": "South Korea",
        "NL": "Netherlands", "SE": "Sweden", "NO": "Norway", "FI": "Finland",
        "DK": "Denmark", "PL": "Poland", "TR": "Turkey", "SA": "Saudi Arabia",
        "AE": "United Arab Emirates", "ZA": "South Africa", "EG": "Egypt",
        "NG": "Nigeria", "KE": "Kenya", "PK": "Pakistan", "BD": "Bangladesh",
        "ID": "Indonesia", "PH": "Philippines", "VN": "Vietnam", "TH": "Thailand",
        "MY": "Malaysia", "SG": "Singapore", "HK": "Hong Kong", "TW": "Taiwan",
        "IL": "Israel", "IR": "Iran", "IQ": "Iraq", "SY": "Syria",
        "JO": "Jordan", "LB": "Lebanon", "EG": "Egypt", "MA": "Morocco",
        "AR": "Argentina", "CL": "Chile", "CO": "Colombia", "PE": "Peru",
        "VE": "Venezuela", "EC": "Ecuador", "UY": "Uruguay", "PY": "Paraguay",
        "BO": "Bolivia", "CU": "Cuba", "DO": "Dominican Republic",
        "GT": "Guatemala", "HN": "Honduras", "SV": "El Salvador",
        "NI": "Nicaragua", "CR": "Costa Rica", "PA": "Panama"
    }
    
    # Known spam/scam number patterns
    SPAM_PATTERNS = {
        "US": {
            "irs_scam": r"^\+1\s*\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}$",
            "spoofed": r"^\+1\s*\(?(000|111|222|333|444|555|666|777|888|999)\)",
        },
        "UK": {
            "premium": r"^\+44\s*(08|09)",
            "spoofed": r"^\+44\s*0{3,}",
        }
    }
    
    # VoIP carrier identifiers
    VOIP_CARRIERS = [
        "google", "skype", "vonage", "magicjack", "ringcentral",
        "textnow", "textfree", "pinger", "sideline", "burner",
        "hushed", "line2", "grasshopper", "google voice", "voip"
    ]
    
    def __init__(self, verbose: bool = True):
        """
        Initialize the phone number analyzer.
        
        Args:
            verbose: Enable verbose output during analysis
        """
        self.verbose = verbose
        self.results: List[PhoneAnalysisResult] = []
        
        if not PHONENUMBERS_AVAILABLE:
            self._print_warning("phonenumbers library not available - limited functionality")
    
    def _print_status(self, message: str, level: str = "INFO") -> None:
        """Print status message with formatting."""
        if not self.verbose:
            return
            
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": "\033[94m",    # Blue
            "SUCCESS": "\033[92m", # Green
            "WARNING": "\033[93m", # Yellow
            "ERROR": "\033[91m",   # Red
            "HEADER": "\033[95m",  # Magenta
        }
        reset = "\033[0m"
        
        color = colors.get(level, colors["INFO"])
        print(f"[{timestamp}] {color}[{level}]{reset} {message}")
    
    def _print_warning(self, message: str) -> None:
        """Print warning message."""
        self._print_status(message, "WARNING")
    
    def _print_error(self, message: str) -> None:
        """Print error message."""
        self._print_status(message, "ERROR")
    
    def _print_success(self, message: str) -> None:
        """Print success message."""
        self._print_status(message, "SUCCESS")
    
    def parse_number(self, phone_number: str, default_region: str = None) -> Optional[Any]:
        """
        Parse a phone number string into a PhoneNumber object.
        
        Args:
            phone_number: Raw phone number string
            default_region: ISO 3166-1 alpha-2 country code for parsing
            
        Returns:
            PhoneNumber object or None if parsing fails
        """
        if not PHONENUMBERS_AVAILABLE:
            return None
            
        try:
            # Clean the input
            cleaned = self._clean_phone_string(phone_number)
            
            # Try parsing with region hint
            if default_region:
                parsed = phonenumbers.parse(cleaned, default_region)
            else:
                # Try to detect region from the number
                parsed = phonenumbers.parse(cleaned, None)
                
            return parsed
            
        except NumberParseException as e:
            self._print_error(f"Failed to parse number: {e}")
            return None
    
    def _clean_phone_string(self, phone_number: str) -> str:
        """
        Clean and normalize phone number string.
        
        Args:
            phone_number: Raw phone number input
            
        Returns:
            Cleaned phone number string
        """
        # Remove common non-digit characters except + and spaces
        cleaned = re.sub(r'[^\d\s\+\-\(\)\.]', '', phone_number)
        
        # Normalize multiple spaces
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()
        
        return cleaned
    
    def _get_phone_type(self, parsed_number: Any) -> Tuple[PhoneType, float]:
        """
        Determine the type of phone number.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Tuple of (PhoneType, confidence_score)
        """
        if not PHONENUMBERS_AVAILABLE:
            return PhoneType.UNKNOWN, 0.0
            
        number_type = phonenumbers.number_type(parsed_number)
        
        type_mapping = {
            PhoneNumberType.FIXED_LINE: (PhoneType.FIXED_LINE, 0.95),
            PhoneNumberType.MOBILE: (PhoneType.MOBILE, 0.95),
            PhoneNumberType.FIXED_LINE_OR_MOBILE: (PhoneType.FIXED_LINE_OR_MOBILE, 0.7),
            PhoneNumberType.TOLL_FREE: (PhoneType.TOLL_FREE, 0.98),
            PhoneNumberType.PREMIUM_RATE: (PhoneType.PREMIUM_RATE, 0.98),
            PhoneNumberType.SHARED_COST: (PhoneType.SHARED_COST, 0.9),
            PhoneNumberType.VOIP: (PhoneType.VOIP, 0.95),
            PhoneNumberType.PERSONAL_NUMBER: (PhoneType.PERSONAL_NUMBER, 0.85),
            PhoneNumberType.PAGER: (PhoneType.PAGER, 0.95),
            PhoneNumberType.UAN: (PhoneType.UAN, 0.9),
            PhoneNumberType.VOICEMAIL: (PhoneType.VOICEMAIL, 0.95),
            PhoneNumberType.UNKNOWN: (PhoneType.UNKNOWN, 0.3),
        }
        
        return type_mapping.get(number_type, (PhoneType.UNKNOWN, 0.3))
    
    def _get_carrier(self, parsed_number: Any) -> str:
        """
        Get carrier information for the phone number.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Carrier name string
        """
        if not PHONENUMBERS_AVAILABLE:
            return "Unknown (library unavailable)"
            
        try:
            carrier_name = carrier.name_for_number(parsed_number, "en")
            return carrier_name if carrier_name else "Unknown Carrier"
        except Exception:
            return "Carrier lookup failed"
    
    def _get_geographic_info(self, parsed_number: Any) -> Tuple[str, str, str]:
        """
        Get geographic information for the phone number.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Tuple of (country_code, country_name, region_description)
        """
        if not PHONENUMBERS_AVAILABLE:
            return "XX", "Unknown", "Unknown"
            
        try:
            # Get region code
            region_code = phonenumbers.region_code_for_number(parsed_number)
            
            # Get country name
            country_name = self.COUNTRY_CODES.get(region_code, "Unknown Country")
            
            # Get geographic description (city/area)
            region_desc = geocoder.description_for_number(parsed_number, "en")
            
            return region_code, country_name, region_desc if region_desc else "Not Available"
            
        except Exception:
            return "XX", "Unknown", "Unknown"
    
    def _get_timezones(self, parsed_number: Any) -> Tuple[List[str], str]:
        """
        Get timezone information for the phone number.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Tuple of (timezone_list, current_time)
        """
        if not PHONENUMBERS_AVAILABLE:
            return [], "Unknown"
            
        try:
            tz_list = timezone.time_zones_for_number(parsed_number)
            
            # Calculate current time in first timezone
            if tz_list:
                import datetime
                from zoneinfo import ZoneInfo
                
                try:
                    tz = ZoneInfo(tz_list[0])
                    current_time = datetime.datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S %Z")
                except Exception:
                    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            else:
                current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            return list(tz_list), current_time
            
        except Exception:
            return [], datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    def _assess_security_risk(self, parsed_number: Any, carrier_name: str) -> Tuple[RiskLevel, List[str]]:
        """
        Perform security risk assessment on the phone number.
        
        Args:
            parsed_number: PhoneNumber object
            carrier_name: Carrier name string
            
        Returns:
            Tuple of (RiskLevel, list_of_security_notes)
        """
        notes = []
        risk_score = 0
        
        # Check for VoIP (often used for anonymity)
        carrier_lower = carrier_name.lower()
        is_voip = any(voip in carrier_lower for voip in self.VOIP_CARRIERS)
        
        if is_voip:
            notes.append("VoIP number detected - may be used for anonymity or temporary purposes")
            risk_score += 1
        
        # Check phone type
        phone_type, _ = self._get_phone_type(parsed_number)
        
        if phone_type == PhoneType.VOIP:
            notes.append("VoIP line type confirmed")
            risk_score += 1
        elif phone_type == PhoneType.PREMIUM_RATE:
            notes.append("Premium rate number - potential billing risk")
            risk_score += 2
        elif phone_type == PhoneType.TOLL_FREE:
            notes.append("Toll-free number - business/organization line")
        
        # Check for potential spoofing patterns
        number_str = phonenumbers.format_number(parsed_number, PhoneNumberFormat.E164)
        region_code = phonenumbers.region_code_for_number(parsed_number)
        
        if region_code in self.SPAM_PATTERNS:
            for pattern_name, pattern in self.SPAM_PATTERNS[region_code].items():
                if re.match(pattern, number_str):
                    notes.append(f"Potential {pattern_name.replace('_', ' ')} pattern detected")
                    risk_score += 2
        
        # Determine overall risk level
        if risk_score >= 4:
            risk_level = RiskLevel.CRITICAL
        elif risk_score >= 3:
            risk_level = RiskLevel.HIGH
        elif risk_score >= 1:
            risk_level = RiskLevel.MEDIUM
        else:
            risk_level = RiskLevel.LOW
        
        if not notes:
            notes.append("No significant security concerns detected")
        
        return risk_level, notes
    
    def _check_line_quality(self, parsed_number: Any, carrier_name: str) -> str:
        """
        Assess the quality and reliability of the phone line.
        
        Args:
            parsed_number: PhoneNumber object
            carrier_name: Carrier name string
            
        Returns:
            Line quality assessment string
        """
        phone_type, confidence = self._get_phone_type(parsed_number)
        
        # High confidence mobile numbers are usually reliable
        if phone_type == PhoneType.MOBILE and confidence > 0.9:
            return "High - Verified mobile line"
        
        # Fixed lines are generally reliable
        if phone_type == PhoneType.FIXED_LINE:
            return "High - Traditional landline"
        
        # VoIP quality depends on provider
        if phone_type == PhoneType.VOIP or "voip" in carrier_name.lower():
            return "Variable - VoIP quality depends on provider"
        
        # Unknown types
        if phone_type == PhoneType.UNKNOWN:
            return "Unknown - Unable to determine line quality"
        
        return "Medium - Standard telecommunications line"
    
    def _estimate_spam_risk(self, parsed_number: Any) -> str:
        """
        Estimate spam/robocall risk for the number.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Spam risk assessment string
        """
        # This is a heuristic assessment
        # Real implementations would check against spam databases
        
        phone_type, _ = self._get_phone_type(parsed_number)
        
        # Premium and toll-free have legitimate business uses
        if phone_type in [PhoneType.PREMIUM_RATE, PhoneType.TOLL_FREE]:
            return "Business Line - May receive legitimate marketing calls"
        
        # VoIP numbers are often used for bulk calling
        if phone_type == PhoneType.VOIP:
            return "Elevated - VoIP numbers are common for automated calls"
        
        # Mobile numbers have lower spam risk
        if phone_type == PhoneType.MOBILE:
            return "Low - Mobile numbers have regulated spam protections"
        
        return "Standard - Typical residential/business line"
    
    def _check_social_presence(self, parsed_number: Any) -> Dict[str, bool]:
        """
        Check potential social media presence indicators.
        Note: This is a placeholder for demonstration.
        Real implementation would require API access and proper authorization.
        
        Args:
            parsed_number: PhoneNumber object
            
        Returns:
            Dictionary of social platform presence indicators
        """
        # Placeholder - real implementation would check:
        # - WhatsApp business API
        # - Telegram username lookup
        # - Viber presence
        # - Signal registration status
        # - Social media account linking
        
        return {
            "whatsapp": False,
            "telegram": False,
            "viber": False,
            "signal": False,
            "facebook": False,
            "twitter": False,
            "linkedin": False
        }
    
    def analyze(self, phone_number: str, default_region: str = None) -> Optional[PhoneAnalysisResult]:
        """
        Perform comprehensive analysis on a phone number.
        
        Args:
            phone_number: Phone number string to analyze
            default_region: Optional region code for parsing
            
        Returns:
            PhoneAnalysisResult object with all analysis data
        """
        self._print_status(f"Starting analysis for: {phone_number}", "HEADER")
        
        if not PHONENUMBERS_AVAILABLE:
            self._print_error("Cannot perform analysis - phonenumbers library required")
            return None
        
        # Parse the number
        parsed = self.parse_number(phone_number, default_region)
        
        if not parsed:
            self._print_error("Failed to parse phone number")
            return PhoneAnalysisResult(
                input_number=phone_number,
                formatted_number="N/A",
                e164_format="N/A",
                international_format="N/A",
                national_format="N/A",
                is_valid=False,
                is_possible=False,
                phone_type="Invalid",
                phone_type_confidence=0.0,
                country_code="XX",
                country_name="Unknown",
                region="Unknown",
                carrier_name="Unknown",
                timezones=[],
                current_time="N/A",
                risk_level="Unknown",
                security_notes=["Failed to parse number"],
                line_quality="Unknown",
                spam_risk="Unknown",
                social_media_presence={},
                analysis_timestamp=datetime.now().isoformat(),
                data_sources=[]
            )
        
        # Validate
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        
        self._print_status(f"Valid: {is_valid}, Possible: {is_possible}")
        
        # Format the number
        e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
        international = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
        national = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
        
        # Get phone type
        phone_type, type_confidence = self._get_phone_type(parsed)
        self._print_status(f"Phone type: {phone_type.value} (confidence: {type_confidence:.0%})")
        
        # Get carrier
        carrier_name = self._get_carrier(parsed)
        self._print_status(f"Carrier: {carrier_name}")
        
        # Get geographic info
        country_code, country_name, region = self._get_geographic_info(parsed)
        self._print_status(f"Location: {country_name} - {region}")
        
        # Get timezone
        timezones, current_time = self._get_timezones(parsed)
        self._print_status(f"Timezone: {timezones[0] if timezones else 'Unknown'}")
        
        # Security assessment
        risk_level, security_notes = self._assess_security_risk(parsed, carrier_name)
        self._print_status(f"Risk level: {risk_level.value}")
        
        # Line quality
        line_quality = self._check_line_quality(parsed, carrier_name)
        
        # Spam risk
        spam_risk = self._estimate_spam_risk(parsed)
        
        # Social presence
        social_presence = self._check_social_presence(parsed)
        
        # Create result
        result = PhoneAnalysisResult(
            input_number=phone_number,
            formatted_number=e164,
            e164_format=e164,
            international_format=international,
            national_format=national,
            is_valid=is_valid,
            is_possible=is_possible,
            phone_type=phone_type.value,
            phone_type_confidence=type_confidence,
            country_code=country_code,
            country_name=country_name,
            region=region,
            carrier_name=carrier_name,
            timezones=timezones,
            current_time=current_time,
            risk_level=risk_level.value,
            security_notes=security_notes,
            line_quality=line_quality,
            spam_risk=spam_risk,
            social_media_presence=social_presence,
            analysis_timestamp=datetime.now().isoformat(),
            data_sources=["phonenumbers library", "internal heuristics"]
        )
        
        self.results.append(result)
        self._print_success("Analysis complete!")
        
        return result


# =============================================================================
# REPORT GENERATOR
# =============================================================================

class ReportGenerator:
    """
    Generate formatted reports from phone number analysis results.
    Supports multiple output formats including text, JSON, and HTML.
    """
    
    def __init__(self, results: List[PhoneAnalysisResult]):
        """
        Initialize the report generator.
        
        Args:
            results: List of PhoneAnalysisResult objects
        """
        self.results = results
    
    def generate_text_report(self, detailed: bool = True) -> str:
        """
        Generate a formatted text report.
        
        Args:
            detailed: Include detailed information
            
        Returns:
            Formatted text report string
        """
        lines = []
        lines.append("=" * 80)
        lines.append("PHONE NUMBER OSINT ANALYSIS REPORT")
        lines.append("=" * 80)
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Total Numbers Analyzed: {len(self.results)}")
        lines.append("=" * 80)
        
        for i, result in enumerate(self.results, 1):
            lines.append(f"\n{'─' * 80}")
            lines.append(f"ANALYSIS #{i}: {result.input_number}")
            lines.append(f"{'─' * 80}")
            
            # Basic Information Section
            lines.append("\n[+] BASIC INFORMATION")
            lines.append("-" * 40)
            lines.append(f"  Input Number:      {result.input_number}")
            lines.append(f"  E.164 Format:      {result.e164_format}")
            lines.append(f"  International:     {result.international_format}")
            lines.append(f"  National Format:   {result.national_format}")
            lines.append(f"  Valid:             {'✓ YES' if result.is_valid else '✗ NO'}")
            lines.append(f"  Possible:          {'✓ YES' if result.is_possible else '✗ NO'}")
            
            # Type Information
            lines.append("\n[+] LINE TYPE INFORMATION")
            lines.append("-" * 40)
            lines.append(f"  Phone Type:        {result.phone_type}")
            lines.append(f"  Confidence:        {result.phone_type_confidence:.0%}")
            lines.append(f"  Line Quality:      {result.line_quality}")
            
            # Carrier Information
            lines.append("\n[+] CARRIER & LOCATION")
            lines.append("-" * 40)
            lines.append(f"  Carrier:           {result.carrier_name}")
            lines.append(f"  Country Code:      {result.country_code}")
            lines.append(f"  Country Name:      {result.country_name}")
            lines.append(f"  Region/Area:       {result.region}")
            
            # Timezone Information
            lines.append("\n[+] TIMEZONE INFORMATION")
            lines.append("-" * 40)
            if result.timezones:
                for tz in result.timezones:
                    lines.append(f"  Timezone:          {tz}")
            else:
                lines.append("  Timezone:          Not available")
            lines.append(f"  Local Time:        {result.current_time}")
            
            # Security Assessment
            lines.append("\n[+] SECURITY ASSESSMENT")
            lines.append("-" * 40)
            risk_icon = {"Low": "🟢", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}.get(result.risk_level, "⚪")
            lines.append(f"  Risk Level:        {risk_icon} {result.risk_level}")
            lines.append(f"  Spam Risk:         {result.spam_risk}")
            lines.append("  Security Notes:")
            for note in result.security_notes:
                lines.append(f"    • {note}")
            
            if detailed:
                # Additional Details
                lines.append("\n[+] ADDITIONAL DETAILS")
                lines.append("-" * 40)
                lines.append(f"  Analysis Time:     {result.analysis_timestamp}")
                lines.append("  Data Sources:")
                for source in result.data_sources:
                    lines.append(f"    • {source}")
        
        lines.append(f"\n{'=' * 80}")
        lines.append("END OF REPORT")
        lines.append("=" * 80)
        
        return "\n".join(lines)
    
    def generate_json_report(self) -> str:
        """
        Generate a JSON format report.
        
        Returns:
            JSON string of all results
        """
        return json.dumps([asdict(r) for r in self.results], indent=2)
    
    def generate_html_report(self) -> str:
        """
        Generate an HTML format report.
        
        Returns:
            HTML string of the report
        """
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Phone OSINT Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #e0e0e0;
            margin: 0;
            padding: 20px;
            min-height: 100vh;
        }}
        .container {{
            max-width: 900px;
            margin: 0 auto;
        }}
        .header {{
            text-align: center;
            padding: 30px;
            background: rgba(255,255,255,0.05);
            border-radius: 15px;
            margin-bottom: 30px;
            border: 1px solid rgba(255,255,255,0.1);
        }}
        .header h1 {{
            margin: 0;
            color: #00d4ff;
            text-shadow: 0 0 20px rgba(0,212,255,0.5);
        }}
        .header p {{
            color: #888;
            margin-top: 10px;
        }}
        .result-card {{
            background: rgba(255,255,255,0.05);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 20px;
            border: 1px solid rgba(255,255,255,0.1);
            transition: transform 0.3s ease;
        }}
        .result-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        }}
        .section {{
            margin-bottom: 20px;
        }}
        .section-title {{
            color: #00d4ff;
            border-bottom: 1px solid rgba(0,212,255,0.3);
            padding-bottom: 8px;
            margin-bottom: 15px;
        }}
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
        }}
        .info-item {{
            background: rgba(0,0,0,0.2);
            padding: 12px;
            border-radius: 8px;
        }}
        .info-label {{
            font-size: 12px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        .info-value {{
            font-size: 16px;
            margin-top: 5px;
            color: #fff;
        }}
        .valid-yes {{ color: #00ff88; }}
        .valid-no {{ color: #ff4444; }}
        .risk-low {{ color: #00ff88; }}
        .risk-medium {{ color: #ffaa00; }}
        .risk-high {{ color: #ff8800; }}
        .risk-critical {{ color: #ff4444; }}
        .security-notes {{
            list-style: none;
            padding: 0;
        }}
        .security-notes li {{
            padding: 8px 12px;
            margin: 5px 0;
            background: rgba(0,0,0,0.2);
            border-radius: 5px;
            border-left: 3px solid #00d4ff;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 12px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📱 Phone OSINT Analysis Report</h1>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Numbers Analyzed: {len(self.results)}</p>
        </div>
"""
        
        for i, result in enumerate(self.results, 1):
            valid_class = "valid-yes" if result.is_valid else "valid-no"
            risk_class = f"risk-{result.risk.lower()}"
            
            html += f"""
        <div class="result-card">
            <div class="section">
                <h2 class="section-title">Analysis #{i}: {result.input_number}</h2>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">E.164 Format</div>
                        <div class="info-value">{result.e164_format}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">International</div>
                        <div class="info-value">{result.international_format}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Status</div>
                        <div class="info-value {valid_class}">{'✓ Valid' if result.is_valid else '✗ Invalid'}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Line Type</div>
                        <div class="info-value">{result.phone_type}</div>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <h3 class="section-title">📍 Location & Carrier</h3>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">Country</div>
                        <div class="info-value">{result.country_name} ({result.country_code})</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Region</div>
                        <div class="info-value">{result.region}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Carrier</div>
                        <div class="info-value">{result.carrier_name}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Local Time</div>
                        <div class="info-value">{result.current_time}</div>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <h3 class="section-title">🔒 Security Assessment</h3>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">Risk Level</div>
                        <div class="info-value {risk_class}">{result.risk_level}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">Spam Risk</div>
                        <div class="info-value">{result.spam_risk}</div>
                    </div>
                </div>
                <ul class="security-notes">
                    {''.join(f'<li>{note}</li>' for note in result.security_notes)}
                </ul>
            </div>
        </div>
"""
        
        html += """
        <div class="footer">
            <p>Phone OSINT Tool - For Ethical Hacking & Cybersecurity Education Only</p>
        </div>
    </div>
</body>
</html>
"""
        
        return html


# =============================================================================
# INTERACTIVE CLI
# =============================================================================

class PhoneOSINTCLI:
    """
    Interactive command-line interface for the Phone OSINT Tool.
    """
    
    BANNER = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║     ██████╗  ██████╗ ████████╗ ██████╗ ███████╗    ███╗   ██╗██╗   ██╗██╗    ║
║    ██╔════╝ ██╔═══██╗╚══██╔══╝██╔════╝ ██╔════╝    ████╗  ██║██║   ██║██║    ║
║    ██║  ███╗██║   ██║   ██║   ██║  ███╗█████╗      ██╔██╗ ██║██║   ██║██║    ║
║    ██║   ██║██║   ██║   ██║   ██║   ██║██╔══╝      ██║╚██╗██║██║   ██║██║    ║
║    ╚██████╔╝╚██████╔╝   ██║   ╚██████╔╝███████╗    ██║ ╚████║╚██████╔╝██║    ║
║     ╚═════╝  ╚═════╝    ╚═╝    ╚═════╝ ╚══════╝    ╚═╝  ╚═══╝ ╚═════╝ ╚═╝    ║
║                                                                              ║
║                    PHONE NUMBER OSINT GATHERING TOOL                        ║
║                         Version 2.0 - Ethical Edition                        ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    
    DISCLAIMER = """
┌──────────────────────────────────────────────────────────────────────────────┐
│                              ⚠️  DISCLAIMER ⚠️                                │
│                                                                              │
│  This tool is designed EXCLUSIVELY for ethical hacking, penetration         │
│  testing, security research, and educational purposes.                      │
│                                                                              │
│  • Use ONLY with proper authorization                                       │
│  • Do NOT use for stalking, harassment, or privacy invasion                 │
│  • Do NOT use for any illegal activities                                    │
│                                                                              │
│  By using this tool, you agree to comply with all applicable laws.          │
│  The author assumes NO liability for misuse.                                │
└──────────────────────────────────────────────────────────────────────────────┘
"""
    
    def __init__(self):
        """Initialize the CLI interface."""
        self.analyzer = PhoneNumberAnalyzer(verbose=True)
        self.results: List[PhoneAnalysisResult] = []
        self.running = True
    
    def clear_screen(self) -> None:
        """Clear the terminal screen."""
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def print_menu(self) -> None:
        """Print the main menu."""
        print("\n" + "─" * 50)
        print("  MAIN MENU")
        print("─" * 50)
        print("  [1] Analyze Single Phone Number")
        print("  [2] Batch Analyze from File")
        print("  [3] View Previous Results")
        print("  [4] Export Results (JSON)")
        print("  [5] Export Results (HTML)")
        print("  [6] Generate Text Report")
        print("  [7] Clear Results")
        print("  [8] Help & Documentation")
        print("  [Q] Quit")
        print("─" * 50)
    
    def analyze_single(self) -> None:
        """Analyze a single phone number."""
        print("\n" + "=" * 50)
        print("  SINGLE NUMBER ANALYSIS")
        print("=" * 50)
        
        phone = input("\nEnter phone number (with country code): ").strip()
        
        if not phone:
            print("[!] No phone number entered.")
            return
        
        # Optional region hint
        print("\nOptional: Enter region code (e.g., US, GB, DE) or press Enter to auto-detect:")
        region = input("Region: ").strip().upper() or None
        
        # Perform analysis
        result = self.analyzer.analyze(phone, region)
        
        if result:
            self.results.append(result)
            print("\n" + "─" * 50)
            print("  QUICK SUMMARY")
            print("─" * 50)
            print(f"  Number: {result.e164_format}")
            print(f"  Valid: {'Yes' if result.is_valid else 'No'}")
            print(f"  Type: {result.phone_type}")
            print(f"  Carrier: {result.carrier_name}")
            print(f"  Location: {result.country_name}")
            print(f"  Risk: {result.risk_level}")
    
    def batch_analyze(self) -> None:
        """Analyze phone numbers from a file."""
        print("\n" + "=" * 50)
        print("  BATCH ANALYSIS")
        print("=" * 50)
        
        filepath = input("\nEnter path to file (one number per line): ").strip()
        
        if not filepath or not os.path.exists(filepath):
            print(f"[!] File not found: {filepath}")
            return
        
        try:
            with open(filepath, 'r') as f:
                numbers = [line.strip() for line in f if line.strip()]
            
            print(f"\n[*] Found {len(numbers)} numbers to analyze")
            
            for i, number in enumerate(numbers, 1):
                print(f"\n[{i}/{len(numbers)}] Analyzing: {number}")
                result = self.analyzer.analyze(number)
                if result:
                    self.results.append(result)
            
            print(f"\n[✓] Batch analysis complete. {len(self.results)} results.")
            
        except Exception as e:
            print(f"[!] Error reading file: {e}")
    
    def view_results(self) -> None:
        """View all stored results."""
        if not self.results:
            print("\n[!] No results to display.")
            return
        
        print("\n" + "=" * 50)
        print(f"  STORED RESULTS ({len(self.results)} entries)")
        print("=" * 50)
        
        for i, result in enumerate(self.results, 1):
            print(f"\n[{i}] {result.e164_format}")
            print(f"    Type: {result.phone_type} | Valid: {result.is_valid}")
            print(f"    Carrier: {result.carrier_name}")
            print(f"    Location: {result.country_name} - {result.region}")
            print(f"    Risk: {result.risk_level}")
    
    def export_json(self) -> None:
        """Export results to JSON file."""
        if not self.results:
            print("\n[!] No results to export.")
            return
        
        filename = f"phone_osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        try:
            generator = ReportGenerator(self.results)
            with open(filename, 'w') as f:
                f.write(generator.generate_json_report())
            
            print(f"\n[✓] JSON report saved: {filename}")
            
        except Exception as e:
            print(f"[!] Export failed: {e}")
    
    def export_html(self) -> None:
        """Export results to HTML file."""
        if not self.results:
            print("\n[!] No results to export.")
            return
        
        filename = f"phone_osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        try:
            generator = ReportGenerator(self.results)
            with open(filename, 'w') as f:
                f.write(generator.generate_html_report())
            
            print(f"\n[✓] HTML report saved: {filename}")
            
        except Exception as e:
            print(f"[!] Export failed: {e}")
    
    def generate_report(self) -> None:
        """Generate and display text report."""
        if not self.results:
            print("\n[!] No results to generate report.")
            return
        
        generator = ReportGenerator(self.results)
        print(generator.generate_text_report())
    
    def clear_results(self) -> None:
        """Clear all stored results."""
        self.results.clear()
        print("\n[✓] All results cleared.")
    
    def show_help(self) -> None:
        """Display help documentation."""
        help_text = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                              📚 DOCUMENTATION                                ║
╚══════════════════════════════════════════════════════════════════════════════╝

PHONE NUMBER FORMATS
────────────────────
The tool accepts various phone number formats:
  • International: +1 555-123-4567
  • E.164: +15551234567
  • National: (555) 123-4567 (requires region code)
  • With spaces: +44 20 7123 4567

SUPPORTED FEATURES
──────────────────
✓ Phone number validation and parsing
✓ Line type detection (Mobile, Fixed, VoIP, Toll-Free, etc.)
✓ Carrier identification
✓ Geographic location (country, region)
✓ Timezone detection
✓ Security risk assessment
✓ Spam risk estimation
✓ Batch processing from file
✓ Multiple export formats (JSON, HTML, Text)

INSTALLATION REQUIREMENTS
─────────────────────────
pip install phonenumbers requests

REGION CODES
────────────
Common ISO 3166-1 alpha-2 codes:
  US - United States      GB - United Kingdom
  CA - Canada             AU - Australia
  DE - Germany            FR - France
  JP - Japan              CN - China
  IN - India              BR - Brazil

LEGAL NOTICE
────────────
This tool must only be used for authorized security testing,
educational purposes, or personal verification. Unauthorized
use may violate privacy laws and telecommunications regulations.

        """
        print(help_text)
    
    def run(self) -> None:
        """Run the main CLI loop."""
        self.clear_screen()
        print(self.BANNER)
        print(self.DISCLAIMER)
        
        input("\nPress Enter to continue...")
        
        while self.running:
            self.print_menu()
            choice = input("\nSelect option: ").strip().upper()
            
            if choice == '1':
                self.analyze_single()
            elif choice == '2':
                self.batch_analyze()
            elif choice == '3':
                self.view_results()
            elif choice == '4':
                self.export_json()
            elif choice == '5':
                self.export_html()
            elif choice == '6':
                self.generate_report()
            elif choice == '7':
                self.clear_results()
            elif choice == '8':
                self.show_help()
            elif choice == 'Q':
                self.running = False
                print("\n[*] Thank you for using Phone OSINT Tool!")
                print("[*] Remember to use this tool ethically and responsibly.")
            else:
                print("\n[!] Invalid option. Please try again.")
            
            if self.running:
                input("\nPress Enter to continue...")


# =============================================================================
# PROGRAMMATIC API
# =============================================================================

def quick_analyze(phone_number: str, region: str = None) -> Dict[str, Any]:
    """
    Quick analysis function for programmatic use.
    
    Args:
        phone_number: Phone number string to analyze
        region: Optional region code for parsing
        
    Returns:
        Dictionary containing analysis results
    """
    analyzer = PhoneNumberAnalyzer(verbose=False)
    result = analyzer.analyze(phone_number, region)
    
    if result:
        return asdict(result)
    return None


def batch_analyze(numbers: List[str], region: str = None) -> List[Dict[str, Any]]:
    """
    Batch analysis function for multiple numbers.
    
    Args:
        numbers: List of phone number strings
        region: Optional region code for parsing
        
    Returns:
        List of dictionaries containing analysis results
    """
    analyzer = PhoneNumberAnalyzer(verbose=False)
    results = []
    
    for number in numbers:
        result = analyzer.analyze(number, region)
        if result:
            results.append(asdict(result))
    
    return results


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def main():
    """Main entry point for the Phone OSINT Tool."""
    # Check for dependencies
    if not PHONENUMBERS_AVAILABLE:
        print("[!] Critical: 'phonenumbers' library is required.")
        print("[!] Install with: pip install phonenumbers")
        sys.exit(1)
    
    # Start CLI
    cli = PhoneOSINTCLI()
    cli.run()


if __name__ == "__main__":
    main()
