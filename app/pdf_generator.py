"""
PDF Report Generator for API Security Analysis
Generates comprehensive PDF reports with charts, tables, and detailed findings.
"""

import io
import os
from datetime import datetime
from typing import Dict, List, Any, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, 
    PageBreak, Image, KeepTogether
)
from reportlab.platypus.flowables import HRFlowable
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics import renderPDF
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
import logging

logger = logging.getLogger(__name__)

class SecurityPDFReportGenerator:
    """Generates comprehensive PDF security analysis reports"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.setup_custom_styles()
        
    def setup_custom_styles(self):
        """Setup custom paragraph styles for the report"""
        
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Title'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.HexColor('#1e40af'),
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Section header style
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading1'],
            fontSize=16,
            spaceAfter=12,
            spaceBefore=20,
            textColor=colors.HexColor('#1f2937'),
            fontName='Helvetica-Bold',
            borderWidth=1,
            borderColor=colors.HexColor('#e5e7eb'),
            borderPadding=8,
            backColor=colors.HexColor('#f9fafb')
        ))
        
        # Subsection header style
        self.styles.add(ParagraphStyle(
            name='SubsectionHeader',
            parent=self.styles['Heading2'],
            fontSize=14,
            spaceAfter=8,
            spaceBefore=12,
            textColor=colors.HexColor('#374151'),
            fontName='Helvetica-Bold'
        ))
        
        # Critical finding style
        self.styles.add(ParagraphStyle(
            name='CriticalFinding',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=8,
            textColor=colors.HexColor('#dc2626'),
            borderWidth=1,
            borderColor=colors.HexColor('#fecaca'),
            borderPadding=8,
            backColor=colors.HexColor('#fef2f2')
        ))
        
        # Warning finding style
        self.styles.add(ParagraphStyle(
            name='WarningFinding',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=8,
            textColor=colors.HexColor('#d97706'),
            borderWidth=1,
            borderColor=colors.HexColor('#fed7aa'),
            borderPadding=8,
            backColor=colors.HexColor('#fffbeb')
        ))
        
        # Info finding style
        self.styles.add(ParagraphStyle(
            name='InfoFinding',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=8,
            textColor=colors.HexColor('#2563eb'),
            borderWidth=1,
            borderColor=colors.HexColor('#dbeafe'),
            borderPadding=8,
            backColor=colors.HexColor('#eff6ff')
        ))

    def generate_vulnerability_chart(self, vulnerabilities: List[Dict]) -> Drawing:
        """Generate a pie chart showing vulnerability distribution"""
        
        # Count vulnerabilities by severity
        severity_counts = {'High': 0, 'Medium': 0, 'Low': 0}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'Low')
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        # Create pie chart
        drawing = Drawing(400, 200)
        pie = Pie()
        pie.x = 50
        pie.y = 50
        pie.width = 150
        pie.height = 150
        
        # Data and labels
        data = [severity_counts['High'], severity_counts['Medium'], severity_counts['Low']]
        labels = ['High Risk', 'Medium Risk', 'Low Risk']
        
        # Only include non-zero values
        filtered_data = []
        filtered_labels = []
        colors_list = []
        color_map = {
            'High Risk': colors.HexColor('#dc2626'),
            'Medium Risk': colors.HexColor('#d97706'),
            'Low Risk': colors.HexColor('#16a34a')
        }
        
        for i, (label, value) in enumerate(zip(labels, data)):
            if value > 0:
                filtered_data.append(value)
                filtered_labels.append(f"{label} ({value})")
                colors_list.append(color_map[label])
        
        if filtered_data:
            pie.data = filtered_data
            pie.labels = filtered_labels
            pie.slices.strokeColor = colors.white
            pie.slices.strokeWidth = 2
            
            # Set colors
            for i, color in enumerate(colors_list):
                pie.slices[i].fillColor = color
            
            drawing.add(pie)
            
            # Add title
            title = String(200, 220, 'Vulnerability Distribution', textAnchor='middle')
            title.fontName = 'Helvetica-Bold'
            title.fontSize = 14
            drawing.add(title)
        
        return drawing

    def generate_security_score_chart(self, total_endpoints: int, secured_endpoints: int) -> Drawing:
        """Generate a bar chart showing security score"""
        
        drawing = Drawing(400, 200)
        
        if total_endpoints > 0:
            security_percentage = (secured_endpoints / total_endpoints) * 100
            unsecured_percentage = 100 - security_percentage
            
            # Create bar chart
            chart = VerticalBarChart()
            chart.x = 50
            chart.y = 50
            chart.height = 120
            chart.width = 300
            
            chart.data = [[security_percentage, unsecured_percentage]]
            chart.categoryAxis.categoryNames = ['Secured', 'Unsecured']
            chart.bars[0].fillColor = colors.HexColor('#16a34a')
            chart.bars[1].fillColor = colors.HexColor('#dc2626')
            
            drawing.add(chart)
            
            # Add title
            title = String(200, 180, f'Security Coverage: {security_percentage:.1f}%', textAnchor='middle')
            title.fontName = 'Helvetica-Bold'
            title.fontSize = 14
            drawing.add(title)
        
        return drawing

    def create_executive_summary(self, data: Dict) -> List:
        """Create executive summary section"""
        story = []
        
        story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        
        # Calculate key metrics
        api_analysis = data.get('api_analysis', {})
        fuzzing_results = data.get('fuzzing_results', {})
        anomaly_detection = data.get('anomaly_detection', {})
        
        endpoint_stats = api_analysis.get('endpoint_stats', {})
        total_endpoints = endpoint_stats.get('total', 0)
        secured_endpoints = endpoint_stats.get('secured', 0)
        
        vulnerabilities = fuzzing_results.get('potential_vulnerabilities', [])
        high_risk_vulns = len([v for v in vulnerabilities if v.get('severity') == 'High'])
        medium_risk_vulns = len([v for v in vulnerabilities if v.get('severity') == 'Medium'])
        low_risk_vulns = len([v for v in vulnerabilities if v.get('severity') == 'Low'])
        
        # Security score calculation
        security_score = (secured_endpoints / total_endpoints * 100) if total_endpoints > 0 else 0
        
        # Summary content
        summary_text = f"""
        This report presents a comprehensive security analysis of the API endpoints. 
        The analysis covered {total_endpoints} endpoints, of which {secured_endpoints} are properly secured 
        ({security_score:.1f}% security coverage).
        
        <b>Key Findings:</b>
        • Total vulnerabilities identified: {len(vulnerabilities)}
        • High-risk vulnerabilities: {high_risk_vulns}
        • Medium-risk vulnerabilities: {medium_risk_vulns}
        • Low-risk vulnerabilities: {low_risk_vulns}
        """
        
        if anomaly_detection:
            anomaly_detected = anomaly_detection.get('anomaly', False)
            confidence = anomaly_detection.get('probability', 0) * 100
            summary_text += f"\n• AI Anomaly Detection: {'ANOMALY DETECTED' if anomaly_detected else 'Normal behavior'}"
            summary_text += f" (Confidence: {confidence:.1f}%)"
        
        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Risk assessment
        if high_risk_vulns > 0:
            risk_level = "HIGH RISK"
            risk_color = "CriticalFinding"
            risk_text = "Immediate action required. Critical vulnerabilities detected that could lead to data breaches or system compromise."
        elif medium_risk_vulns > 0:
            risk_level = "MEDIUM RISK"
            risk_color = "WarningFinding"
            risk_text = "Action required within next sprint. Security issues that should be addressed promptly."
        else:
            risk_level = "LOW RISK"
            risk_color = "InfoFinding"
            risk_text = "Good security posture. Minor issues that can be addressed in regular maintenance."
        
        story.append(Paragraph(f"<b>Overall Risk Level: {risk_level}</b>", self.styles['SubsectionHeader']))
        story.append(Paragraph(risk_text, self.styles[risk_color]))
        story.append(Spacer(1, 20))
        
        return story

    def create_api_analysis_section(self, data: Dict) -> List:
        """Create API analysis section"""
        story = []
        
        story.append(Paragraph("API Analysis", self.styles['SectionHeader']))
        
        api_analysis = data.get('api_analysis', {})
        base_url = data.get('base_url', 'N/A')
        
        # Basic info
        story.append(Paragraph(f"<b>Base URL:</b> {base_url}", self.styles['Normal']))
        story.append(Spacer(1, 10))
        
        # Endpoint statistics
        endpoint_stats = api_analysis.get('endpoint_stats', {})
        if endpoint_stats:
            stats_data = [
                ['Metric', 'Count'],
                ['Total Endpoints', str(endpoint_stats.get('total', 0))],
                ['Secured Endpoints', str(endpoint_stats.get('secured', 0))],
                ['Deprecated Endpoints', str(endpoint_stats.get('deprecated', 0))],
            ]
            
            stats_table = Table(stats_data, colWidths=[2*inch, 1*inch])
            stats_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f3f4f6')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1f2937')),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb'))
            ]))
            
            story.append(stats_table)
            story.append(Spacer(1, 20))
        
        # Security coverage chart
        total_endpoints = endpoint_stats.get('total', 0)
        secured_endpoints = endpoint_stats.get('secured', 0)
        
        if total_endpoints > 0:
            story.append(self.generate_security_score_chart(total_endpoints, secured_endpoints))
            story.append(Spacer(1, 20))
        
        # Endpoints list (limited to first 20 for PDF)
        endpoints = api_analysis.get('endpoints', [])
        if endpoints:
            story.append(Paragraph("Discovered Endpoints (Top 20)", self.styles['SubsectionHeader']))
            
            endpoint_data = [['Method', 'Path', 'Security', 'Status']]
            for endpoint in endpoints[:20]:  # Limit to 20 for PDF readability
                method = endpoint.get('method', 'GET')
                path = endpoint.get('path', '')
                secured = '🔒 Secured' if endpoint.get('security') else '🔓 Open'
                deprecated = 'Deprecated' if endpoint.get('deprecated') else 'Active'
                
                # Truncate long paths
                if len(path) > 40:
                    path = path[:37] + '...'
                
                endpoint_data.append([method, path, secured, deprecated])
            
            endpoint_table = Table(endpoint_data, colWidths=[0.8*inch, 3*inch, 1*inch, 0.8*inch])
            endpoint_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f3f4f6')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1f2937')),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP')
            ]))
            
            story.append(endpoint_table)
            
            if len(endpoints) > 20:
                story.append(Spacer(1, 10))
                story.append(Paragraph(f"<i>... and {len(endpoints) - 20} more endpoints</i>", self.styles['Normal']))
        
        story.append(Spacer(1, 20))
        return story

    def create_vulnerability_section(self, data: Dict) -> List:
        """Create vulnerability analysis section"""
        story = []
        
        story.append(Paragraph("Vulnerability Assessment", self.styles['SectionHeader']))
        
        fuzzing_results = data.get('fuzzing_results', {})
        vulnerabilities = fuzzing_results.get('potential_vulnerabilities', [])
        
        if not vulnerabilities:
            story.append(Paragraph("✅ No vulnerabilities detected in the analysis.", self.styles['InfoFinding']))
            story.append(Spacer(1, 20))
            return story
        
        # Vulnerability distribution chart
        story.append(self.generate_vulnerability_chart(vulnerabilities))
        story.append(Spacer(1, 20))
        
        # Group vulnerabilities by severity
        high_vulns = [v for v in vulnerabilities if v.get('severity') == 'High']
        medium_vulns = [v for v in vulnerabilities if v.get('severity') == 'Medium']
        low_vulns = [v for v in vulnerabilities if v.get('severity') == 'Low']
        
        # High severity vulnerabilities
        if high_vulns:
            story.append(Paragraph("🚨 High Risk Vulnerabilities", self.styles['SubsectionHeader']))
            for vuln in high_vulns:
                vuln_text = f"""
                <b>{vuln.get('type', 'Unknown Vulnerability')}</b><br/>
                <b>Endpoint:</b> {vuln.get('path', vuln.get('endpoint', 'N/A'))}<br/>
                <b>Method:</b> {vuln.get('method', 'GET')}<br/>
                """
                if vuln.get('description'):
                    vuln_text += f"<b>Description:</b> {vuln.get('description')}<br/>"
                
                vuln_text += "<b>Recommendation:</b> Immediate remediation required. Apply security patches and review access controls."
                
                story.append(Paragraph(vuln_text, self.styles['CriticalFinding']))
                story.append(Spacer(1, 10))
        
        # Medium severity vulnerabilities
        if medium_vulns:
            story.append(Paragraph("⚠️ Medium Risk Vulnerabilities", self.styles['SubsectionHeader']))
            for vuln in medium_vulns:
                vuln_text = f"""
                <b>{vuln.get('type', 'Unknown Vulnerability')}</b><br/>
                <b>Endpoint:</b> {vuln.get('path', vuln.get('endpoint', 'N/A'))}<br/>
                <b>Method:</b> {vuln.get('method', 'GET')}<br/>
                """
                if vuln.get('description'):
                    vuln_text += f"<b>Description:</b> {vuln.get('description')}<br/>"
                
                vuln_text += "<b>Recommendation:</b> Schedule for next sprint. Monitor for exploitation attempts."
                
                story.append(Paragraph(vuln_text, self.styles['WarningFinding']))
                story.append(Spacer(1, 10))
        
        # Low severity vulnerabilities (summarized)
        if low_vulns:
            story.append(Paragraph("ℹ️ Low Risk Issues", self.styles['SubsectionHeader']))
            low_summary = f"Found {len(low_vulns)} low-risk issues that can be addressed in regular maintenance cycles. "
            low_types = list(set([v.get('type', 'Unknown') for v in low_vulns]))
            low_summary += f"Issue types: {', '.join(low_types[:5])}"
            if len(low_types) > 5:
                low_summary += f" and {len(low_types) - 5} others."
            
            story.append(Paragraph(low_summary, self.styles['InfoFinding']))
        
        story.append(Spacer(1, 20))
        return story

    def create_anomaly_detection_section(self, data: Dict) -> List:
        """Create AI anomaly detection section"""
        story = []
        
        anomaly_detection = data.get('anomaly_detection')
        if not anomaly_detection:
            return story
        
        story.append(Paragraph("AI-Based Anomaly Detection", self.styles['SectionHeader']))
        
        anomaly_detected = anomaly_detection.get('anomaly', False)
        confidence = anomaly_detection.get('probability', 0) * 100
        model_name = anomaly_detection.get('model', 'Unknown')
        
        # Detection result
        if anomaly_detected:
            result_text = f"""
            <b>🚨 ANOMALY DETECTED</b><br/>
            The AI model has identified suspicious activity patterns in your API that deviate from normal behavior.<br/>
            <b>Confidence Level:</b> {confidence:.1f}%<br/>
            <b>Model Used:</b> {model_name}<br/>
            <b>Recommendation:</b> Immediate investigation recommended. Review recent API activity and access patterns.
            """
            story.append(Paragraph(result_text, self.styles['CriticalFinding']))
        else:
            result_text = f"""
            <b>✅ NORMAL BEHAVIOR DETECTED</b><br/>
            The AI model analysis indicates normal API behavior patterns with no suspicious anomalies detected.<br/>
            <b>Confidence Level:</b> {confidence:.1f}%<br/>
            <b>Model Used:</b> {model_name}<br/>
            <b>Status:</b> Continue regular monitoring and maintain current security practices.
            """
            story.append(Paragraph(result_text, self.styles['InfoFinding']))
        
        # Model information
        story.append(Spacer(1, 15))
        story.append(Paragraph("Model Information", self.styles['SubsectionHeader']))
        
        model_info = f"""
        The anomaly detection system uses a Random Forest machine learning model trained on API behavior patterns.
        The model analyzes multiple features including endpoint counts, security configurations, response times,
        and vulnerability patterns to identify anomalous behavior that might indicate security threats or unusual activity.
        """
        
        story.append(Paragraph(model_info, self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        return story

    def create_recommendations_section(self, data: Dict) -> List:
        """Create recommendations section"""
        story = []
        
        story.append(Paragraph("Security Recommendations", self.styles['SectionHeader']))
        
        recommendations = data.get('recommendations', [])
        
        # Generate automatic recommendations based on findings
        auto_recommendations = []
        
        # Check API analysis
        api_analysis = data.get('api_analysis', {})
        endpoint_stats = api_analysis.get('endpoint_stats', {})
        
        if endpoint_stats.get('total', 0) > endpoint_stats.get('secured', 0):
            unsecured_count = endpoint_stats.get('total', 0) - endpoint_stats.get('secured', 0)
            auto_recommendations.append({
                'severity': 'High',
                'type': 'Authentication',
                'message': f'Implement authentication for {unsecured_count} unsecured endpoints to prevent unauthorized access.'
            })
        
        if endpoint_stats.get('deprecated', 0) > 0:
            auto_recommendations.append({
                'severity': 'Medium',
                'type': 'Maintenance',
                'message': f'Review and update {endpoint_stats.get("deprecated")} deprecated endpoints to maintain API security.'
            })
        
        # Check vulnerabilities
        fuzzing_results = data.get('fuzzing_results', {})
        vulnerabilities = fuzzing_results.get('potential_vulnerabilities', [])
        high_vulns = [v for v in vulnerabilities if v.get('severity') == 'High']
        
        if high_vulns:
            auto_recommendations.append({
                'severity': 'Critical',
                'type': 'Security',
                'message': f'Address {len(high_vulns)} critical vulnerabilities immediately to prevent potential security breaches.'
            })
        
        # Combine recommendations
        all_recommendations = recommendations + auto_recommendations
        
        if not all_recommendations:
            story.append(Paragraph("✅ No specific recommendations at this time. Continue monitoring and regular security assessments.", self.styles['InfoFinding']))
        else:
            # Group by severity
            critical_recs = [r for r in all_recommendations if r.get('severity') == 'Critical']
            high_recs = [r for r in all_recommendations if r.get('severity') == 'High']
            medium_recs = [r for r in all_recommendations if r.get('severity') == 'Medium']
            low_recs = [r for r in all_recommendations if r.get('severity') == 'Low']
            
            # Display recommendations by severity
            for severity, recs, style in [
                ('Critical Priority', critical_recs, 'CriticalFinding'),
                ('High Priority', high_recs, 'CriticalFinding'),
                ('Medium Priority', medium_recs, 'WarningFinding'),
                ('Low Priority', low_recs, 'InfoFinding')
            ]:
                if recs:
                    story.append(Paragraph(severity, self.styles['SubsectionHeader']))
                    for i, rec in enumerate(recs, 1):
                        rec_text = f"""
                        <b>{i}. {rec.get('type', 'General')}</b><br/>
                        {rec.get('message', 'No details provided.')}
                        """
                        story.append(Paragraph(rec_text, self.styles[style]))
                        story.append(Spacer(1, 8))
        
        story.append(Spacer(1, 20))
        return story

    def create_appendix_section(self, data: Dict) -> List:
        """Create appendix with technical details"""
        story = []
        
        story.append(PageBreak())
        story.append(Paragraph("Appendix: Technical Details", self.styles['SectionHeader']))
        
        # Analysis metadata
        timestamp = data.get('timestamp', datetime.utcnow().isoformat())
        analysis_duration = data.get('analysis_duration', 'N/A')
        
        metadata_text = f"""
        <b>Report Generated:</b> {datetime.fromisoformat(timestamp.replace('Z', '+00:00')).strftime('%Y-%m-%d %H:%M:%S UTC') if timestamp else 'N/A'}<br/>
        <b>Analysis Duration:</b> {analysis_duration}<br/>
        <b>Tool Version:</b> API Security Scanner v1.0<br/>
        <b>Scan Type:</b> Comprehensive Security Analysis
        """
        
        story.append(Paragraph(metadata_text, self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Methodology
        story.append(Paragraph("Methodology", self.styles['SubsectionHeader']))
        methodology_text = """
        This security analysis was performed using automated scanning techniques including:
        
        1. <b>API Discovery:</b> Parsing OpenAPI/Swagger specifications to identify all available endpoints
        2. <b>Security Assessment:</b> Analyzing authentication requirements, security headers, and access controls
        3. <b>Vulnerability Scanning:</b> Testing for common security vulnerabilities including injection attacks, authentication bypasses, and sensitive data exposure
        4. <b>AI Analysis:</b> Machine learning-based anomaly detection to identify unusual patterns and potential threats
        5. <b>Risk Assessment:</b> Categorizing findings by severity and business impact
        """
        
        story.append(Paragraph(methodology_text, self.styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Disclaimer
        story.append(Paragraph("Disclaimer", self.styles['SubsectionHeader']))
        disclaimer_text = """
        This automated security analysis provides a snapshot of potential security issues based on the API specification and 
        automated testing. Manual security review and penetration testing may reveal additional vulnerabilities. 
        This report should be used as part of a comprehensive security assessment program.
        
        The analysis is based on publicly available API specifications and does not include testing of internal systems 
        or authenticated endpoints without proper authorization.
        """
        
        story.append(Paragraph(disclaimer_text, self.styles['Normal']))
        
        return story

    def generate_pdf_report(self, data: Dict, output_path: str = None) -> str:
        """Generate comprehensive PDF security report"""
        
        try:
            # Create output path if not provided
            if not output_path:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                output_path = f"security_analysis_report_{timestamp}.pdf"
            
            # Create PDF document
            doc = SimpleDocTemplate(
                output_path,
                pagesize=A4,
                rightMargin=72,
                leftMargin=72,
                topMargin=72,
                bottomMargin=18
            )
            
            # Build the story (content)
            story = []
            
            # Title page
            story.append(Spacer(1, 2*inch))
            story.append(Paragraph("API Security Analysis Report", self.styles['CustomTitle']))
            story.append(Spacer(1, 0.5*inch))
            
            # Report info
            base_url = data.get('base_url', 'N/A')
            timestamp = data.get('timestamp', datetime.utcnow().isoformat())
            
            report_info = f"""
            <b>Target API:</b> {base_url}<br/>
            <b>Generated:</b> {datetime.now().strftime('%B %d, %Y at %H:%M UTC')}<br/>
            <b>Report Type:</b> Comprehensive Security Assessment
            """
            
            story.append(Paragraph(report_info, self.styles['Normal']))
            story.append(Spacer(1, 1*inch))
            
            # Add a separator line
            story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e5e7eb')))
            story.append(PageBreak())
            
            # Executive Summary
            story.extend(self.create_executive_summary(data))
            
            # API Analysis
            story.extend(self.create_api_analysis_section(data))
            
            # Vulnerability Assessment
            story.extend(self.create_vulnerability_section(data))
            
            # Anomaly Detection
            story.extend(self.create_anomaly_detection_section(data))
            
            # Recommendations
            story.extend(self.create_recommendations_section(data))
            
            # Appendix
            story.extend(self.create_appendix_section(data))
            
            # Build PDF
            doc.build(story)
            
            logger.info(f"PDF report generated successfully: {output_path}")
            return output_path
            
        except Exception as e:
            logger.error(f"Error generating PDF report: {str(e)}")
            raise

def generate_security_pdf_report(analysis_data: Dict, output_path: str = None) -> str:
    """Convenience function to generate PDF report"""
    generator = SecurityPDFReportGenerator()
    return generator.generate_pdf_report(analysis_data, output_path)