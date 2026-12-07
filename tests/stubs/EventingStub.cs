// For building the agent service with Mono in the tests only: Mono hasn't Windows' event log reader, so this
// stands in for the parts the service uses (same names and types). Using it fails, as watching a missing log does.
using System;

namespace System.Diagnostics.Eventing.Reader
{
    public enum PathType { LogName = 1, FilePath = 2 }

    public class EventLogQuery
    {
        public EventLogQuery(string path, PathType pathType, string query) { }
    }

    public class EventLogException : Exception
    {
        public EventLogException(string message) : base(message) { }
    }

    public class EventLogNotFoundException : EventLogException
    {
        public EventLogNotFoundException(string message) : base(message) { }
    }

    public abstract class EventRecord : IDisposable
    {
        public abstract int Id { get; }
        public abstract string LogName { get; }
        public abstract System.Collections.Generic.IList<EventProperty> Properties { get; }
        public void Dispose() { }
    }

    public sealed class EventProperty
    {
        public object Value { get { return null; } }
    }

    public sealed class EventRecordWrittenEventArgs : EventArgs
    {
        public EventRecord EventRecord { get { return null; } }
        public Exception EventException { get { return null; } }
    }

    public class EventLogWatcher : IDisposable
    {
        public EventLogWatcher(EventLogQuery query) { throw new PlatformNotSupportedException("no event logs here (Mono)"); }
        public event EventHandler<EventRecordWrittenEventArgs> EventRecordWritten;
        public bool Enabled { get; set; }
        public void Dispose() { if (EventRecordWritten != null) { } }
    }
}
