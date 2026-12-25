// Compiled alongside the unmodified probe body in this test-only namespace.
// The socket and TLS handshake are real. Only the timing of successful connect
// completion is controlled: all callers borrow the same fixture-owned task.
namespace VernimpTest.CompletedConnect {
    using System;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading.Tasks;

    internal sealed class TcpClient : System.Net.Sockets.TcpClient {
        private static readonly Task Completion = MakeCompletion();
        private static Task MakeCompletion() {
            var source = new TaskCompletionSource<bool>();
            source.SetResult(true);
            return source.Task; // private to this fixture, never Task.CompletedTask
        }

        public TcpClient(AddressFamily family) : base(family) { }
        public TcpClient(IPEndPoint local) : base(local) { }
        public new Task ConnectAsync(IPAddress address, int port) {
            if (!IPAddress.Loopback.Equals(address)) throw new InvalidOperationException();
            base.Connect(address, port);
            return Completion;
        }

        // Both the original APM path and the task path receive the same result.
        public new IAsyncResult BeginConnect(IPAddress address, int port, AsyncCallback callback, object state) {
            if (callback != null || state != null) throw new InvalidOperationException();
            return ConnectAsync(address, port);
        }
        public new void EndConnect(IAsyncResult result) { ((Task)result).GetAwaiter().GetResult(); }
    }
}
