using System.Net;
using System.Net.Http;

namespace SimpleSSLToolkit.Core.Updates;

/// <summary>A download failed, worded so it can be shown as it is.</summary>
public sealed class DownloadException(string message, bool notFound = false, Exception? inner = null) : Exception(message, inner)
{
    public bool NotFound { get; } = notFound;
}

/// <summary>Fetches a file from the internet. Behind an interface so update logic can be tested offline.</summary>
public interface IWebFetcher
{
    /// <exception cref="DownloadException">Anything that stops the download.</exception>
    Task<byte[]> GetAsync(string url, int maxBytes, CancellationToken cancel = default) => GetAsync(url, maxBytes, allowHttp: false, cancel);

    /// <param name="allowHttp">
    /// Accept a plain http address. Only for certificates, which authorities publish that way and
    /// which are checked by their signature afterwards; never for anything that will be run.
    /// </param>
    /// <exception cref="DownloadException">Anything that stops the download.</exception>
    Task<byte[]> GetAsync(string url, int maxBytes, bool allowHttp, CancellationToken cancel = default);
}

/// <summary>
/// HTTPS only, except for fetching a published certificate. The toolkit contacts the
/// internet solely when the user presses a button, and sends nothing but the request itself.
/// </summary>
public sealed class HttpWebFetcher : IWebFetcher
{
    private static readonly HttpClient Client = Create();

    private static HttpClient Create()
    {
        var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5 })
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SimpleSSLToolkit");
        client.DefaultRequestHeaders.Accept.ParseAdd("*/*");
        return client;
    }

    public Task<byte[]> GetAsync(string url, int maxBytes, CancellationToken cancel = default) => GetAsync(url, maxBytes, allowHttp: false, cancel);

    public async Task<byte[]> GetAsync(string url, int maxBytes, bool allowHttp, CancellationToken cancel = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && !(allowHttp && uri.Scheme == Uri.UriSchemeHttp)))
            throw new DownloadException(allowHttp ? "That is not a web address." : "Only secure (https) addresses are used for updates.");

        try
        {
            using var response = await Client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound)
                throw new DownloadException($"{uri.Host} has nothing at that address.", notFound: true);
            if (!response.IsSuccessStatusCode)
                throw new DownloadException($"{uri.Host} answered with an error ({(int)response.StatusCode}).");
            if (!allowHttp && response.RequestMessage?.RequestUri is { } final && final.Scheme != Uri.UriSchemeHttps)
                throw new DownloadException("The download was redirected to an insecure address and was stopped.");

            await using var stream = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancel).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > maxBytes)
                    throw new DownloadException("The download is far larger than expected and was stopped.");
                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        catch (HttpRequestException e)
        {
            throw new DownloadException($"Could not reach {uri.Host}. Check that this machine has internet access. ({e.Message})", inner: e);
        }
        catch (OperationCanceledException e) when (!cancel.IsCancellationRequested)
        {
            throw new DownloadException($"{uri.Host} took too long to answer.", inner: e);
        }
        catch (IOException e)
        {
            throw new DownloadException($"The download from {uri.Host} was interrupted. ({e.Message})", inner: e);
        }
    }
}
