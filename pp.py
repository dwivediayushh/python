import streamlit as st
import pandas as pd
import plotly.express as px
import re
from io import StringIO

# Function to parse the log data
def parse_log_data(log_lines):
    log_entries = []
    for line in log_lines:
        # Match lines with SSH login attempts
        ssh_login_success = re.search(r'Accepted .* for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)
        ssh_login_failure = re.search(r'error: PAM: Authentication failed for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)
       
        if ssh_login_success:
            username = ssh_login_success.group(1)
            ip_address = ssh_login_success.group(2)
            status = 'success'
            timestamp = line[:15]  # Extract timestamp
            log_entries.append({'timestamp': timestamp, 'username': username, 'ip_address': ip_address, 'status': status})
       
        elif ssh_login_failure:
            username = ssh_login_failure.group(1)
            ip_address = ssh_login_failure.group(2)
            status = 'failed'
            timestamp = line[:15]  # Extract timestamp
            log_entries.append({'timestamp': timestamp, 'username': username, 'ip_address': ip_address, 'status': status})

    return pd.DataFrame(log_entries)

# Title of the dashboard
st.title("Cybersecurity Log Analysis Dashboard")
st.markdown("### Analyze SSH login attempts to identify security trends and anomalies.")

# File upload
uploaded_file = st.file_uploader("Upload your syslog file", type=["log", "txt"])

if uploaded_file is not None:
    # Read the uploaded file
    log_lines = uploaded_file.read().decode("utf-8").splitlines()

    # Parse the log data
    df = parse_log_data(log_lines)

    # Display the DataFrame
    st.subheader("Parsed Log Data")
    st.dataframe(df)

    # Sidebar for user input
    st.sidebar.header("User  Input")
    status_filter = st.sidebar.selectbox("Select Status", ['All', 'Success', 'Failed'])

    # Filter data based on user input
    if status_filter == 'Success':
        filtered_data = df[df['status'] == 'success']
    elif status_filter == 'Failed':
        filtered_data = df[df['status'] == 'failed']
    else:
        filtered_data = df

    # Display the filtered DataFrame
    st.subheader("Filtered Log Data")
    st.dataframe(filtered_data)

    # Display failed logins per IP address
    fail = df[df['status'] == 'failed']
    fail_count = fail.groupby('ip_address').size().reset_index(name='failed_count')
    fig_fail = px.bar(fail_count, x='ip_address', y='failed_count', title='Failed Logins per IP Address', color='failed_count')
    st.plotly_chart(fig_fail)

    # Pie chart for success vs failure
    status_count = df['status'].value_counts().reset_index()
    status_count.columns = ['Status', 'Count']
    fig_pie = px.pie(status_count, names='Status', values='Count', title='Success vs Failure Distribution')
    st.plotly_chart(fig_pie)

    # Time-based visualization
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%b %d %H:%M:%S', errors='coerce')
    time_series = df.groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    time_series['status'] = 'Total Attempts'
   
    # Separate successful and failed attempts
    success_series = df[df['status'] == 'success'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    success_series['status'] = 'Success'
   
    failure_series = df[df['status'] == 'failed'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
    failure_series['status'] = 'Failure'
   
    # Combine the time series data
    combined_series = pd.concat([success_series, failure_series, time_series], ignore_index=True)

    # Plot time series
    fig_time = px.line(combined_series, x='timestamp', y='count', color='status', title='SSH Login Attempts Over Time', markers=True)
    st.plotly_chart(fig_time)

    # Analyze IP addresses
    st.subheader("IP Address Analysis")
    ip_analysis = df.groupby(['ip_address', 'status']).size().reset_index(name='count')
    st.dataframe(ip_analysis)

    # Highlight anomalies (e.g., IPs with a high number of failed attempts)
    anomalies = ip_analysis[ip_analysis['status'] == 'failed'][ip_analysis['count'] > 2]  # Example threshold
    if not anomalies.empty:
        st.write("Anomalous IP Addresses (High Failed Attempts):")
        st.dataframe(anomalies)

    # Download button for CSV
    csv = filtered_data.to_csv(index=False)
    st.download_button("Download Filtered Data as CSV", csv, "filtered_data.csv", "text/csv")

    # Additional insights
    st.subheader("Insights")
    st.write(f"Total Log Entries: {len(df)}")
    st.write(f"Total Successes: {df['status'].value_counts().get('success', 0)}")
    st.write(f"Total Failures: {df['status'].value_counts().get('failed', 0)}")
    st.write(f"Unique Users: {df['username'].nunique()}")
    st.write(f"Unique IP Addresses: {df['ip_address'].nunique()}")
else:
    st.warning("Please upload a syslog file to analyze.")